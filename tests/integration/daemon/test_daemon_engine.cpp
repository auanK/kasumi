#include "application/daemon.hpp"
#include "daemon/error_classification.hpp"
#include "daemon/engine/fast_poll.hpp"
#include "daemon/engine/profile_state.hpp"
#include "daemon/engine/session_state.hpp"
#include "application/execute.hpp"
#include "history_storage/commit_cache.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "application/observation/history.hpp"
#include "application/profile.hpp"
#include "application/use_cases/context.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/profile.hpp"
#include "runtime/resolver.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>

namespace {

using namespace std::chrono_literals;
namespace app = kasumi::application;

template <typename Pred>
bool wait_until(Pred pred,
                std::chrono::milliseconds timeout = std::chrono::seconds{15}) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(30ms);
    }
    return pred();
}

struct TwoPeerSetup {
    kasumi::test::TempWorkspace workspace;
    app::ExecutionEnvironment env;
    std::filesystem::path peer_a_dir;
    std::filesystem::path peer_b_dir;
    std::filesystem::path remote_dir;
    std::string hex_key = std::string(64, '7');

    static TwoPeerSetup
    create(const std::string& prefix,
           app::KeyStorage storage = app::KeyStorage::File,
           std::optional<std::uint32_t> sync_interval = 10U) {
        TwoPeerSetup setup{
            .workspace = kasumi::test::make_temp_workspace(prefix),
        };
        setup.env = app::ExecutionEnvironment{
            .app_data_dir =
                kasumi::test::workspace_path(setup.workspace, "app")};
        setup.peer_a_dir =
            kasumi::test::workspace_path(setup.workspace, "peer_a");
        setup.peer_b_dir =
            kasumi::test::workspace_path(setup.workspace, "peer_b");
        setup.remote_dir =
            kasumi::test::workspace_path(setup.workspace, "remote");
        std::filesystem::create_directories(setup.peer_a_dir);
        std::filesystem::create_directories(setup.peer_b_dir);
        std::filesystem::create_directories(setup.remote_dir);

        const auto create_p = [&](std::string name,
                                  const std::filesystem::path& local_dir) {
            app::Profile prof{
                .name = std::move(name),
                .local_dir = local_dir,
                .remote_dir = kasumi::platform::path::to_utf8(setup.remote_dir),
                .min_history_depth = 5U,
                .min_history_age_hours = 6U,
                .key_storage = storage,
                .sync_interval_seconds = sync_interval,
            };
            const auto res = app::create_profile(
                setup.env, prof, app::MasterKeyHex{setup.hex_key});
            EXPECT_TRUE(res.has_value()) << res.error().detail;
        };
        create_p("peer_a", setup.peer_a_dir);
        create_p("peer_b", setup.peer_b_dir);

        const app::Credentials creds =
            storage == app::KeyStorage::Memory
                ? app::Credentials{app::MasterKeyHex{setup.hex_key}}
                : app::Credentials{app::NoCredentials{}};

        kasumi::test::write_text(setup.peer_a_dir / "seed.txt", "initial-seed");
        const auto sync_a = app::execute(
            app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                            .profile_name = "peer_a"},
                                .credentials = creds,
                                .environment = setup.env});
        EXPECT_TRUE(sync_a.has_value())
            << (sync_a ? std::string{} : sync_a.error().detail);
        const auto sync_b = app::execute(
            app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                            .profile_name = "peer_b"},
                                .credentials = creds,
                                .environment = setup.env});
        EXPECT_TRUE(sync_b.has_value())
            << (sync_b ? std::string{} : sync_b.error().detail);
        return setup;
    }
};

auto start_test_daemon(const app::ExecutionEnvironment& env,
                       app::DaemonOptions opts = {}) {
    const auto config = env.app_data_dir / "web" / "web.json";
    if (!std::filesystem::exists(config))
        kasumi::test::write_text(config, R"({"port":0})");
    return app::start_daemon_session(env, opts);
}

TEST(DaemonEngineTest, WarmTransportCanBeReusedButNotReturnedAfterReload) {
    namespace dd = app::daemon_detail;
    namespace transport = kasumi::transport;
    auto setup = TwoPeerSetup::create("kasumi-daemon-transport-lease-");
    const auto path = setup.env.app_data_dir / "config.toml";
    auto profiles = kasumi::runtime::load_profiles(path);
    ASSERT_TRUE(profiles.has_value());
    for (auto& profile : *profiles) {
        profile.paused = true;
        profile.watch_enabled = false;
    }
    ASSERT_TRUE(kasumi::runtime::save_profiles(path, *profiles));
    auto config = kasumi::runtime::load_profile(path, "peer_a");
    ASSERT_TRUE(config.has_value());
    auto session = start_test_daemon(setup.env);
    ASSERT_TRUE(session.has_value()) << session.error().detail;
    auto& state = *session->state;

    auto initial = dd::borrow_warm_transport(state, config->name, *config);
    ASSERT_TRUE(initial.generation);
    ASSERT_TRUE(initial.binding);
    auto opened = transport::open_transport(config->remote_dir);
    ASSERT_TRUE(opened.has_value());
    const auto* original_handle = opened->state.get();
    dd::return_warm_transport(state,
                              config->name,
                              initial.generation,
                              initial.binding,
                              std::move(*opened));

    auto checked_out = dd::borrow_warm_transport(state, config->name, *config);
    ASSERT_TRUE(transport::valid(checked_out.transport));
    EXPECT_EQ(checked_out.transport.state.get(), original_handle);

    auto peer = std::ranges::find(
        *profiles, config->name, &kasumi::runtime::ProfileData::name);
    ASSERT_NE(peer, profiles->end());
    const auto old_bandwidth = peer->bandwidth_limit;
    peer->bandwidth_limit = "1M";
    ASSERT_TRUE(kasumi::runtime::save_profiles(path, *profiles));
    ASSERT_TRUE(dd::reload_session_state(state));
    peer->bandwidth_limit = old_bandwidth;
    ASSERT_TRUE(kasumi::runtime::save_profiles(path, *profiles));
    ASSERT_TRUE(dd::reload_session_state(state));

    dd::return_warm_transport(state,
                              config->name,
                              checked_out.generation,
                              checked_out.binding,
                              std::move(checked_out.transport));
    auto current = dd::borrow_warm_transport(state, config->name, *config);
    ASSERT_TRUE(current.generation);
    EXPECT_NE(current.generation, checked_out.generation);
    EXPECT_EQ(current.binding, checked_out.binding);
    EXPECT_FALSE(transport::valid(current.transport));
}

TEST(DaemonEngineTest, LogCursorContinuesAfterRestart) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-log-restart-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};

    auto first = start_test_daemon(env);
    ASSERT_TRUE(first) << first.error().detail;
    app::stop_daemon_session(*first);
    const auto offline = app::query_daemon_events(env, {});
    ASSERT_TRUE(offline) << offline.error().detail;
    ASSERT_FALSE(offline->events.empty());
    EXPECT_EQ(offline->events.back().kind, "stopped");

    auto next = start_test_daemon(env);
    ASSERT_TRUE(next) << next.error().detail;
    const auto resumed = app::query_daemon_events(
        env, app::DaemonLogQuery{.since_seq = offline->latest_seq});
    ASSERT_TRUE(resumed) << resumed.error().detail;
    ASSERT_EQ(resumed->events.size(), 1U);
    EXPECT_EQ(resumed->events.front().kind, "started");
    EXPECT_EQ(resumed->events.front().seq, offline->latest_seq + 1U);
    EXPECT_EQ(resumed->latest_seq, resumed->events.front().seq);
}

TEST(DaemonEngineTest, EnforcesSingleInstanceLockAndIpcSecurity) {
    auto setup =
        TwoPeerSetup::create("kasumi-daemon-lock-", app::KeyStorage::File, 0U);

    app::DaemonOptions opts;
    opts.watch_debounce = 150ms;
    opts.config_poll_interval = 200ms;
    auto first = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    EXPECT_TRUE(app::is_daemon_running(setup.env));

    const auto duplicate = start_test_daemon(setup.env, opts);
    ASSERT_FALSE(duplicate.has_value());
    EXPECT_EQ(duplicate.error().code, app::DaemonErrorCode::AlreadyRunning);

    const auto status = app::query_daemon_status(setup.env);
    ASSERT_TRUE(status.has_value()) << status.error().detail;
    EXPECT_TRUE(status->running);
    EXPECT_GT(status->ipc_port, 0U);
    EXPECT_EQ(status->profiles.size(), 2U);

    // Unauthenticated or browser-originated requests must be rejected.
    httplib::Client unauth("127.0.0.1", status->ipc_port);
    const auto r_unauth = unauth.Get("/v1/status");
    ASSERT_TRUE(r_unauth);
    EXPECT_EQ(r_unauth->status, 403);

    const auto r_origin = unauth.Get(
        "/v1/status", httplib::Headers{{"Origin", "https://evil.example"}});
    ASSERT_TRUE(r_origin);
    EXPECT_EQ(r_origin->status, 403);

    ASSERT_TRUE(app::stop_running_daemon(setup.env).has_value());
    EXPECT_FALSE(app::is_daemon_session_running(*first));
    EXPECT_FALSE(app::is_daemon_running(setup.env));
}

TEST(DaemonEngineTest,
     WebLoginRequiresPrivateBootstrapAndGuardsBrowserMutations) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-web-auth-");
    app::ExecutionEnvironment env{.app_data_dir = workspace->root};
    auto daemon = start_test_daemon(env);
    ASSERT_TRUE(daemon) << daemon.error().detail;
    const auto status = app::query_daemon_session_status(*daemon);
    ASSERT_TRUE(status);
    httplib::Client client("127.0.0.1", status->ipc_port);
    const std::string origin =
        "http://127.0.0.1:" + std::to_string(status->ipc_port);
    httplib::Headers headers{{"Origin", origin}};
    const auto post = [&](const std::string& path, const nlohmann::json& body) {
        return client.Post(path, headers, body.dump(), "application/json");
    };
    const auto initial = client.Get("/v1/auth/status");
    ASSERT_TRUE(initial);
    EXPECT_FALSE(
        nlohmann::json::parse(initial->body).at("configured").get<bool>());
    auto denied = client.Get("/v1/auth/status",
                             httplib::Headers{{"Host", "foreign.invalid"}});
    ASSERT_TRUE(denied);
    EXPECT_EQ(denied->status, 403);
    std::string bootstrap;
    std::ifstream(env.app_data_dir / "web" / "bootstrap.token") >> bootstrap;
    ASSERT_EQ(bootstrap.size(), 64u);
    nlohmann::json setup{{"bootstrap_token", bootstrap},
                         {"password", "example password for test"}};
    // Exercise the header guards without racing a body upload against an
    // early rejection that can close the connection.
    auto missing_origin =
        client.Post("/v1/auth/password", "", "application/json");
    ASSERT_TRUE(missing_origin) << httplib::to_string(missing_origin.error());
    EXPECT_EQ(missing_origin->status, 403);
    ASSERT_EQ(post("/v1/auth/password", setup)->status, 200);
    EXPECT_FALSE(
        std::filesystem::exists(env.app_data_dir / "web" / "bootstrap.token"));
    EXPECT_EQ(post("/v1/auth/password", setup)->status, 403);
    nlohmann::json login{{"username", "admin"},
                         {"password", "example password for test"}};
    auto logged = post("/v1/auth/login", login);
    ASSERT_TRUE(logged);
    ASSERT_EQ(logged->status, 200);
    auto cookie = logged->get_header_value("Set-Cookie");
    EXPECT_NE(cookie.find("HttpOnly"), std::string::npos);
    EXPECT_NE(cookie.find("SameSite=Strict"), std::string::npos);
    cookie.resize(cookie.find(';'));
    headers.emplace("Cookie", cookie);
    ASSERT_EQ(client.Get("/v1/status", headers)->status, 200);
    const auto reload = [&] {
        return client.Post("/v1/reload", headers, "", "application/json");
    };
    const auto missing_csrf = reload();
    ASSERT_TRUE(missing_csrf) << httplib::to_string(missing_csrf.error());
    EXPECT_EQ(missing_csrf->status, 403);
    headers.emplace("X-CSRF-Token",
                    nlohmann::json::parse(logged->body)
                        .at("csrf_token")
                        .get<std::string>());
    const auto reloaded = reload();
    ASSERT_TRUE(reloaded) << httplib::to_string(reloaded.error());
    EXPECT_EQ(reloaded->status, 200);
    headers.erase("Origin");
    headers.emplace("Origin", "https://foreign.invalid");
    const auto cross_origin = reload();
    ASSERT_TRUE(cross_origin) << httplib::to_string(cross_origin.error());
    EXPECT_EQ(cross_origin->status, 403);
    headers.erase("Origin");
    headers.emplace("Origin", origin);
    EXPECT_EQ(client.Get("/v1/reload", headers)->status, 404);
    EXPECT_EQ(post("/v1/auth/logout", {})->status, 200);
    EXPECT_EQ(client.Get("/v1/status", headers)->status, 403);
    login["password"] = "incorrect test password";
    EXPECT_EQ(post("/v1/auth/login", login)->status, 401);
    EXPECT_EQ(post("/v1/auth/login", login)->status, 429);
}

TEST(DaemonEngineTest, RefusesPublicListenerWithoutPassword) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-web-bind-");
    app::ExecutionEnvironment env{.app_data_dir = workspace->root};
    kasumi::test::write_text(env.app_data_dir / "web" / "web.json",
                             R"({"bind":"0.0.0.0"})");
    const auto daemon = start_test_daemon(env);
    ASSERT_FALSE(daemon);
    EXPECT_EQ(daemon.error().code, app::DaemonErrorCode::ConfigFailure);
}

TEST(DaemonEngineTest,
     WatchesFilesWithDebounceSelfSuppressionAndFastNoopPolls) {
    auto setup = TwoPeerSetup::create(
        "kasumi-daemon-watch-", app::KeyStorage::File, 10U);
    app::DaemonOptions opts;
    opts.watch_debounce = 150ms;
    opts.watch_max_wait = 600ms;
    opts.config_poll_interval = 200ms;
    opts.full_scan_verification_interval = 10min;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    // Initial baseline sync establishes warm observation + watcher baseline.
    const auto trig =
        app::trigger_daemon_session_sync(*session, "peer_a", true);
    ASSERT_TRUE(trig.has_value()) << trig.error().detail;
    EXPECT_TRUE(trig->failures.empty());
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());

    // Wait a moment so periodic idle fast polls can run safely on both
    // profiles.
    EXPECT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() &&
               st->profiles[0].warm_transport_active &&
               st->profiles[0].watcher_active;
    }));

    // Modify file on peer_a -> watcher triggers debounced auto-sync!
    const auto a_before = app::query_daemon_session_status(*session, "peer_a")
                              ->profiles[0]
                              .sync_runs;
    kasumi::test::write_text(setup.peer_a_dir / "note.txt", "from-peer-a");
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && st->profiles[0].sync_runs > a_before;
        },
        15s));

    // Trigger peer_b to download note.txt and ensure self-mutation suppression
    // avoids cascading extra sync runs from its own download!
    const auto b_before = app::query_daemon_session_status(*session, "peer_b")
                              ->profiles[0]
                              .sync_runs;
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "note.txt"),
              "from-peer-a");
    std::this_thread::sleep_for(500ms);
    const auto b_after = app::query_daemon_session_status(*session, "peer_b")
                             ->profiles[0]
                             .sync_runs;
    EXPECT_EQ(b_after, b_before + 1U);

    // Pause peer_a, write ignored/non-ignored file -> stays paused cleanly.
    ASSERT_TRUE(app::pause_daemon_profile(setup.env, "peer_a").has_value());
    const auto paused_st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(paused_st.has_value());
    EXPECT_EQ(paused_st->profiles[0].state, app::DaemonProfileState::Paused);
    EXPECT_FALSE(paused_st->profiles[0].watcher_active);
    ASSERT_TRUE(app::resume_daemon_profile(setup.env, "peer_a").has_value());

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest, FastNoopPollIncrementsWithoutExtraSyncRuns) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-fastpoll-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '3');

    ASSERT_TRUE(
        app::create_profile(
            env,
            app::Profile{
                .name = "main",
                .local_dir = local_dir,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = app::KeyStorage::File,
                .sync_interval_seconds = 0U,
            },
            app::MasterKeyHex{hex_key})
            .has_value());
    kasumi::test::write_text(local_dir / "doc.txt", "v1");
    const auto init_sync = app::execute(app::ExecutionInput{
        .request = {.operation = app::Operation::Sync, .profile_name = "main"},
        .credentials = app::NoCredentials{},
        .environment = env});
    ASSERT_TRUE(init_sync.has_value())
        << (init_sync ? std::string{} : init_sync.error().detail);

    // Set sync_interval_seconds directly in TOML? 10s is min valid in config,
    // so wait up to 13s to observe a genuine timer-driven fast no-op poll!
    auto profs = app::list_profiles(env);
    ASSERT_TRUE(profs && profs->size() == 1U);
    (*profs)[0].sync_interval_seconds = 10U;
    ASSERT_TRUE(app::update_profile(env, (*profs)[0], false).has_value());

    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    opts.full_scan_verification_interval = 10min;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    // Wait for initial check (runs=1) and at least 3 consecutive 10s periodic
    // fast no-op polls without falling back to an extra full sync run.
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st = app::query_daemon_session_status(*session, "main");
            return st && st->profiles[0].sync_runs >= 1U &&
                   st->profiles[0].fast_noop_polls >= 3U;
        },
        45s));
    const auto st = app::query_daemon_session_status(*session, "main");
    ASSERT_TRUE(st.has_value());
    EXPECT_EQ(st->profiles[0].sync_runs, 1U);
    EXPECT_GE(st->profiles[0].fast_noop_polls, 3U);
    EXPECT_TRUE(st->profiles[0].warm_transport_active);

    ASSERT_TRUE(app::cancel_daemon_session_profile(*session, "main"));
    const auto events = app::query_daemon_session_events(
        *session, app::DaemonLogQuery{.profile_name = "main"});
    ASSERT_TRUE(events) << events.error().detail;
    const auto cancel =
        std::ranges::find(events->events, "cancelled", &app::DaemonEvent::kind);
    ASSERT_NE(cancel, events->events.end());
    EXPECT_NE(std::ranges::find(events->events.begin(),
                                cancel,
                                "fast_noop",
                                &app::DaemonEvent::kind),
              cancel);
    EXPECT_TRUE(
        std::ranges::is_sorted(events->events, {}, &app::DaemonEvent::seq));

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     MemoryProfileStartsLockedVerifiesKeyUnlocksSyncsAndLocks) {
    auto setup =
        TwoPeerSetup::create("kasumi-daemon-mem-", app::KeyStorage::Memory, 0U);

    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    const auto locked_st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(locked_st.has_value());
    EXPECT_EQ(locked_st->profiles[0].state, app::DaemonProfileState::Locked);
    EXPECT_TRUE(locked_st->profiles[0].locked);

    // Wrong key must be rejected before storing in memory.
    const auto bad_unlock = app::unlock_daemon_profile(
        setup.env, "peer_a", app::MasterKeyHex{std::string(64, 'a')});
    ASSERT_FALSE(bad_unlock.has_value());
    EXPECT_EQ(bad_unlock.error().code, app::DaemonErrorCode::InvalidCredential);

    // Right key unlocks via encrypted IPC payload.
    ASSERT_TRUE(app::unlock_daemon_profile(
                    setup.env, "peer_a", app::MasterKeyHex{setup.hex_key})
                    .has_value());

    kasumi::test::write_text(setup.peer_a_dir / "secret.txt", "ram-only-key");
    const auto sync_res = app::trigger_daemon_sync(setup.env, "peer_a", true);
    ASSERT_TRUE(sync_res.has_value()) << sync_res.error().detail;
    EXPECT_TRUE(sync_res->failures.empty());

    // Lock erases key from SecureKeyArena cleanly.
    ASSERT_TRUE(app::lock_daemon_profile(setup.env, "peer_a").has_value());
    const auto relocked = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(relocked.has_value());
    EXPECT_TRUE(relocked->profiles[0].locked);
    EXPECT_EQ(relocked->profiles[0].state, app::DaemonProfileState::Locked);

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest, CircuitBreakerTripsOnEmptyLocalAndDefersOnExternalLock) {
    auto setup = TwoPeerSetup::create(
        "kasumi-daemon-safety-", app::KeyStorage::File, 0U);
    std::atomic_uint lock_backoffs{0};
    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    opts.on_event = [&](const app::DaemonEvent& event) {
        if (event.profile_name == "peer_a" && event.kind == "backoff")
            ++lock_backoffs;
    };
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());

    // Hold external profile lock simulating a concurrent CLI execution.
    auto ext_lock = kasumi::platform::acquire_profile_lock(
        setup.env.app_data_dir / "locks" / "profile-peer_a.lock");
    ASSERT_TRUE(ext_lock.has_value()) << ext_lock.error();

    const auto cli_busy = app::execute({
        .request = {.operation = app::Operation::Sync,
                    .profile_name = "peer_a"},
        .environment = setup.env,
    });
    EXPECT_FALSE(cli_busy);
    if (!cli_busy) {
        EXPECT_TRUE(cli_busy.error().lock_busy);
        EXPECT_EQ(cli_busy.error().detail,
                  "profile is already in use by another execution");
    }
    for (const auto operation :
         {app::Operation::GarbageCollect, app::Operation::Repack}) {
        const auto plan = app::execute({
            .request = {.operation = operation,
                        .profile_name = "peer_a",
                        .dry_run = true},
            .environment = setup.env,
        });
        EXPECT_FALSE(plan);
        if (!plan) {
            EXPECT_TRUE(plan.error().lock_busy);
            EXPECT_EQ(plan.error().detail,
                      "profile is already in use by another execution");
        }
    }
    const auto blocked_sync =
        app::trigger_daemon_session_sync(*session, "peer_a", true);
    ASSERT_TRUE(blocked_sync.has_value());
    EXPECT_FALSE(blocked_sync->failures.empty());
    const auto busy_status =
        app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(busy_status.has_value());
    EXPECT_EQ(busy_status->profiles[0].last_outcome, "waiting_for_local_lock");
    EXPECT_EQ(busy_status->profiles[0].backoff_seconds, 0U);
    const auto sync_runs = busy_status->profiles[0].sync_runs;
    kasumi::test::write_text(setup.peer_a_dir / "pending.txt", "from watcher");
    kasumi::platform::release_profile_lock(*ext_lock);
    EXPECT_TRUE(wait_until([&] {
        const auto status =
            app::query_daemon_session_status(*session, "peer_a");
        return status && status->profiles[0].sync_runs > sync_runs;
    }));
    EXPECT_EQ(lock_backoffs.load(), 0U);

    // Delete local_dir while DB has history -> empty_local_blocked trips
    // NeedsAttention circuit breaker cleanly without touching remote!
    std::filesystem::remove_all(setup.peer_b_dir);
    const auto guard_sync =
        app::trigger_daemon_session_sync(*session, "peer_b", true);
    ASSERT_TRUE(guard_sync.has_value());
    EXPECT_FALSE(guard_sync->failures.empty());
    const auto attn = app::query_daemon_session_status(*session, "peer_b");
    ASSERT_TRUE(attn.has_value());
    EXPECT_EQ(attn->profiles[0].state, app::DaemonProfileState::NeedsAttention);

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest, PauseDuringLockAndDaemonLogsCancelWork) {
    auto setup =
        TwoPeerSetup::create("kasumi-daemon-p0p1-", app::KeyStorage::File, 0U);
    const auto profiles = app::list_profiles(setup.env);
    ASSERT_TRUE(profiles && profiles->size() == 2U);

    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    opts.startup_stagger = 0ms;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    const auto init_st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(init_st.has_value());
    EXPECT_GE(init_st->api_version, 1U);
    EXPECT_FALSE(init_st->kasumi_version.empty());
    ASSERT_EQ(init_st->profiles.size(), 1U);
    EXPECT_FALSE(init_st->profiles[0].local_dir.empty());
    EXPECT_FALSE(init_st->profiles[0].remote_dir.empty());

    // Simulate pausing while profile lock is held externally -> must succeed
    // and stay paused across config_poll ticks without auto-unpausing.
    auto ext_lock = kasumi::platform::acquire_profile_lock(
        setup.env.app_data_dir / "locks" / "profile-peer_a.lock");
    ASSERT_TRUE(ext_lock.has_value()) << ext_lock.error();
    ASSERT_TRUE(app::pause_daemon_profile(setup.env, "peer_a").has_value());
    kasumi::platform::release_profile_lock(*ext_lock);

    std::this_thread::sleep_for(600ms);
    const auto paused_st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(paused_st.has_value());
    EXPECT_EQ(paused_st->profiles[0].state, app::DaemonProfileState::Paused);

    // Reloading & resuming works cleanly.
    ASSERT_TRUE(app::resume_daemon_profile(setup.env, "peer_a").has_value());
    ASSERT_TRUE(app::reload_running_daemon(setup.env).has_value());

    // Cancel request succeeds over session & IPC even when idle.
    EXPECT_TRUE(app::cancel_daemon_profile(setup.env, "peer_a").has_value());

    // Persistent daemon logs + filtered query work.
    const auto logs = app::query_daemon_events(
        setup.env,
        app::DaemonLogQuery{.profile_name = "peer_a", .max_lines = 50U});
    ASSERT_TRUE(logs.has_value()) << logs.error().detail;
    EXPECT_FALSE(logs->log_path.empty());
    EXPECT_FALSE(logs->events.empty());

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     ClassifiesConcurrentLocalMutationAsTransientAndInvariantsAsPermanent) {
    using app::Error;
    using app::ErrorCode;
    namespace dd = kasumi::application::daemon_detail;

    const auto check = [](const Error& err,
                          bool expected_transient,
                          bool expected_concurrent) {
        EXPECT_EQ(dd::is_transient_sync_error(err), expected_transient)
            << err.detail;
        EXPECT_EQ(dd::is_concurrent_local_mutation_error(err),
                  expected_concurrent)
            << err.detail;
    };

    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "composition_mismatch: materialized tree does not "
                          "match reconciled candidate tree"},
          true,
          true);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "composition_mismatch: local materialization "
                          "diverges from observed head"},
          true,
          true);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "concurrent_modification: file changed during sync"},
          true,
          true);

    check(Error{.code = ErrorCode::PlanFailure,
                .detail = "verify the destination and profile key",
                .cause = app::ErrorCause::BootstrapDestinationConflict},
          false,
          false);
    check(Error{.code = ErrorCode::PlanFailure,
                .detail = "connection to a vault with incompatible history",
                .cause = app::ErrorCause::BootstrapDestinationConflict},
          false,
          false);

    // True internal invariants or corruption must still trip NeedsAttention.
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "composition_mismatch: reconciliation input and "
                          "result do not match"},
          false,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail =
                    "composition_mismatch: input cannot reproduce result: "
                    "invalid input"},
          false,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "corrupt ciphertext block"},
          false,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "initial sync required",
                .empty_local_blocked = true},
          false,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "disk full",
                .insufficient_disk_space = true},
          false,
          false);
    check(
        Error{.code = ErrorCode::CredentialFailure, .detail = "wrong password"},
        false,
        false);

    // Transient network / lock errors backoff without marking local race.
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "busy",
                .lock_busy = true},
          true,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "busy",
                .remote_busy = true},
          true,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "connection reset by peer"},
          true,
          false);
    check(Error{.code = ErrorCode::SynchronizationFailure,
                .detail = "RC request timed out"},
          true,
          false);
}

TEST(DaemonEngineTest,
     ConcurrentLocalEditsDuringSyncConvergeWithoutTrippingNeedsAttention) {
    auto setup =
        TwoPeerSetup::create("kasumi-daemon-race-", app::KeyStorage::File, 10U);
    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.config_poll_interval = 200ms;
    opts.full_scan_verification_interval = 10min;
    opts.enable_ipc_server = false;

    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    std::atomic<bool> saw_needs_attention{false};
    std::atomic<bool> writer_done{false};
    std::thread writer([&] {
        for (int i = 0; i < 40; ++i) {
            kasumi::test::write_text(setup.peer_a_dir / "f0.md",
                                     "v-" + std::to_string(i));
            kasumi::test::write_text(setup.peer_a_dir / "f1.md",
                                     "side-" + std::to_string(i));
            if (i % 5 == 0) {
                std::error_code ec;
                std::filesystem::rename(
                    setup.peer_a_dir / "f1.md", setup.peer_a_dir / "f2.md", ec);
            }
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            if (st && !st->profiles.empty() &&
                st->profiles[0].state ==
                    app::DaemonProfileState::NeedsAttention) {
                saw_needs_attention.store(true, std::memory_order_relaxed);
            }
            std::this_thread::sleep_for(20ms);
        }
        writer_done.store(true, std::memory_order_release);
    });

    while (!writer_done.load(std::memory_order_acquire)) {
        static_cast<void>(
            app::trigger_daemon_session_sync(*session, "peer_a", false));
        std::this_thread::sleep_for(60ms);
    }
    writer.join();

    kasumi::test::write_text(setup.peer_a_dir / "f0.md",
                             "final-converged-value");
    std::this_thread::sleep_for(300ms);
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && !st->profiles.empty() &&
                   st->profiles[0].state == app::DaemonProfileState::Idle &&
                   st->profiles[0].dirty_paths_count == 0U;
        },
        15s));
    EXPECT_FALSE(saw_needs_attention.load(std::memory_order_relaxed));

    const auto final_a = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(final_a && !final_a->profiles.empty());
    EXPECT_NE(final_a->profiles[0].state,
              app::DaemonProfileState::NeedsAttention);

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "f0.md"),
              "final-converged-value");

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     FullUserLifecycleCreateEditRenameDeletePauseResumeReloadAndFastStop) {
    auto setup =
        TwoPeerSetup::create("kasumi-daemon-life-", app::KeyStorage::File, 10U);
    app::DaemonOptions opts;
    opts.watch_debounce = 80ms;
    opts.watch_max_wait = 250ms;
    opts.config_poll_interval = 200ms;
    opts.full_scan_verification_interval = 10min;

    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    auto wait_sync_delta = [&](std::uint64_t before) {
        return wait_until(
            [&] {
                const auto st =
                    app::query_daemon_session_status(*session, "peer_a");
                return st && !st->profiles.empty() &&
                       st->profiles[0].sync_runs > before &&
                       st->profiles[0].state == app::DaemonProfileState::Idle &&
                       st->profiles[0].dirty_paths_count == 0U;
            },
            15s);
    };

    // 1. Create
    const auto s0 = app::query_daemon_session_status(*session, "peer_a")
                        ->profiles[0]
                        .sync_runs;
    kasumi::test::write_text(setup.peer_a_dir / "doc.md", "v1");
    ASSERT_TRUE(wait_sync_delta(s0));
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "doc.md"), "v1");

    // 2. Edit
    const auto s1 = app::query_daemon_session_status(*session, "peer_a")
                        ->profiles[0]
                        .sync_runs;
    kasumi::test::write_text(setup.peer_a_dir / "doc.md", "v2");
    ASSERT_TRUE(wait_sync_delta(s1));
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "doc.md"), "v2");

    // 3. Rename
    const auto s2 = app::query_daemon_session_status(*session, "peer_a")
                        ->profiles[0]
                        .sync_runs;
    std::filesystem::rename(setup.peer_a_dir / "doc.md",
                            setup.peer_a_dir / "doc-renamed.md");
    ASSERT_TRUE(wait_sync_delta(s2));
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_FALSE(std::filesystem::exists(setup.peer_b_dir / "doc.md"));
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "doc-renamed.md"),
              "v2");

    // 4. Pause + edit while paused + resume
    ASSERT_TRUE(app::pause_daemon_profile(setup.env, "peer_a").has_value());
    const auto paused_runs =
        app::query_daemon_session_status(*session, "peer_a")
            ->profiles[0]
            .sync_runs;
    kasumi::test::write_text(setup.peer_a_dir / "paused.md", "while-paused");
    std::this_thread::sleep_for(400ms);
    const auto paused_st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(paused_st && !paused_st->profiles.empty());
    EXPECT_EQ(paused_st->profiles[0].state, app::DaemonProfileState::Paused);
    EXPECT_EQ(paused_st->profiles[0].sync_runs, paused_runs);

    ASSERT_TRUE(app::resume_daemon_profile(setup.env, "peer_a").has_value());
    ASSERT_TRUE(wait_sync_delta(paused_runs));
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "paused.md"),
              "while-paused");

    // 5. Delete + reload + timed stop
    const auto s3 = app::query_daemon_session_status(*session, "peer_a")
                        ->profiles[0]
                        .sync_runs;
    std::filesystem::remove(setup.peer_a_dir / "doc-renamed.md");
    ASSERT_TRUE(wait_sync_delta(s3));
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_FALSE(std::filesystem::exists(setup.peer_b_dir / "doc-renamed.md"));

    ASSERT_TRUE(app::reload_running_daemon(setup.env).has_value());
    const auto stop_started = std::chrono::steady_clock::now();
    app::stop_daemon_session(*session);
    EXPECT_LT(std::chrono::steady_clock::now() - stop_started, 5s);
}

TEST(DaemonEngineTest,
     TwoIndependentDaemonsConvergeRemoteEditsConflictsAndMassDeletes) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-daemon-2p-");
    const app::ExecutionEnvironment env_a{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app_a")};
    const app::ExecutionEnvironment env_b{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app_b")};
    const auto dir_a = kasumi::test::workspace_path(workspace, "vault_a");
    const auto dir_b = kasumi::test::workspace_path(workspace, "vault_b");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(dir_a);
    std::filesystem::create_directories(dir_b);
    std::filesystem::create_directories(remote_dir);

    const std::string hex_key(64, '5');
    ASSERT_TRUE(
        app::create_profile(
            env_a,
            app::Profile{
                .name = "peer_a",
                .local_dir = dir_a,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = app::KeyStorage::File,
                .sync_interval_seconds = 10U,
            },
            app::MasterKeyHex{hex_key})
            .has_value());
    ASSERT_TRUE(
        app::create_profile(
            env_b,
            app::Profile{
                .name = "peer_b",
                .local_dir = dir_b,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = app::KeyStorage::File,
                .sync_interval_seconds = 10U,
            },
            app::MasterKeyHex{hex_key})
            .has_value());

    kasumi::test::write_text(dir_a / "conflict.md", "base-line\n");
    ASSERT_TRUE(app::execute(app::ExecutionInput{
                                 .request = {.operation = app::Operation::Sync,
                                             .profile_name = "peer_a"},
                                 .credentials = app::NoCredentials{},
                                 .environment = env_a})
                    .has_value());
    ASSERT_TRUE(app::execute(app::ExecutionInput{
                                 .request = {.operation = app::Operation::Sync,
                                             .profile_name = "peer_b"},
                                 .credentials = app::NoCredentials{},
                                 .environment = env_b})
                    .has_value());

    app::DaemonOptions opts;
    opts.watch_debounce = 80ms;
    opts.watch_max_wait = 250ms;
    opts.config_poll_interval = 150ms;
    opts.full_scan_verification_interval = 10min;

    auto session_a = start_test_daemon(env_a, opts);
    ASSERT_TRUE(session_a.has_value()) << session_a.error().detail;
    auto session_b = start_test_daemon(env_b, opts);
    ASSERT_TRUE(session_b.has_value()) << session_b.error().detail;

    ASSERT_TRUE(app::trigger_daemon_session_sync(*session_a, "peer_a", true)
                    .has_value());
    ASSERT_TRUE(app::trigger_daemon_session_sync(*session_b, "peer_b", true)
                    .has_value());
    ASSERT_TRUE(wait_until([&] {
        const auto sa = app::query_daemon_session_status(*session_a, "peer_a");
        const auto sb = app::query_daemon_session_status(*session_b, "peer_b");
        return sa && sb && !sa->profiles.empty() && !sb->profiles.empty() &&
               sa->profiles[0].watcher_active && sb->profiles[0].watcher_active;
    }));

    // 1. Multi-chunk payload (~2 MiB) + note on peer_a -> peer_b downloads
    //    intact and self-suppression prevents cascading extra sync runs.
    const std::string large_payload(2U * 1024U * 1024U, 'K');
    const auto a_s0 = app::query_daemon_session_status(*session_a, "peer_a")
                          ->profiles[0]
                          .sync_runs;
    kasumi::test::write_text(dir_a / "large_2mb.bin", large_payload);
    kasumi::test::write_text(dir_a / "hello.md", "from-daemon-a");
    ASSERT_TRUE(wait_until(
        [&] {
            const auto sa =
                app::query_daemon_session_status(*session_a, "peer_a");
            return sa && sa->profiles[0].sync_runs > a_s0 &&
                   sa->profiles[0].state == app::DaemonProfileState::Idle &&
                   sa->profiles[0].dirty_paths_count == 0U;
        },
        15s));

    const auto b_s0 = app::query_daemon_session_status(*session_b, "peer_b")
                          ->profiles[0]
                          .sync_runs;
    ASSERT_TRUE(app::trigger_daemon_session_sync(*session_b, "peer_b", true)
                    .has_value());
    EXPECT_EQ(kasumi::test::read_text(dir_b / "hello.md"), "from-daemon-a");
    EXPECT_EQ(kasumi::test::read_text(dir_b / "large_2mb.bin"), large_payload);
    std::this_thread::sleep_for(400ms);
    EXPECT_EQ(app::query_daemon_session_status(*session_b, "peer_b")
                  ->profiles[0]
                  .sync_runs,
              b_s0 + 1U);

    // 2. Real simultaneous conflict: pause peer_b, edit conflict.md on both
    //    daemons, resume peer_b -> materializes .kasumiconflict_* without
    //    tripping NeedsAttention on either daemon.
    ASSERT_TRUE(app::pause_daemon_profile(env_b, "peer_b").has_value());
    const auto a_s1 = app::query_daemon_session_status(*session_a, "peer_a")
                          ->profiles[0]
                          .sync_runs;
    kasumi::test::write_text(dir_a / "conflict.md", "edited-on-a\n");
    ASSERT_TRUE(wait_until(
        [&] {
            const auto sa =
                app::query_daemon_session_status(*session_a, "peer_a");
            return sa && sa->profiles[0].sync_runs > a_s1 &&
                   sa->profiles[0].state == app::DaemonProfileState::Idle;
        },
        15s));
    kasumi::test::write_text(dir_b / "conflict.md", "edited-on-b\n");
    ASSERT_TRUE(app::resume_daemon_profile(env_b, "peer_b").has_value());
    ASSERT_TRUE(app::trigger_daemon_session_sync(*session_b, "peer_b", true)
                    .has_value());

    bool saw_conflict_file = false;
    for (const auto& entry : std::filesystem::directory_iterator(dir_b)) {
        const auto name =
            kasumi::platform::path::to_utf8(entry.path().filename());
        if (name.find("kasumiconflict") != std::string::npos) {
            saw_conflict_file = true;
        }
    }
    EXPECT_TRUE(saw_conflict_file);
    EXPECT_NE(app::query_daemon_session_status(*session_a, "peer_a")
                  ->profiles[0]
                  .state,
              app::DaemonProfileState::NeedsAttention);
    EXPECT_NE(app::query_daemon_session_status(*session_b, "peer_b")
                  ->profiles[0]
                  .state,
              app::DaemonProfileState::NeedsAttention);

    // 3. Mass delete propagates from peer_a -> peer_b cleanly.
    const auto a_s2 = app::query_daemon_session_status(*session_a, "peer_a")
                          ->profiles[0]
                          .sync_runs;
    std::filesystem::remove(dir_a / "large_2mb.bin");
    std::filesystem::remove(dir_a / "hello.md");
    ASSERT_TRUE(wait_until(
        [&] {
            const auto sa =
                app::query_daemon_session_status(*session_a, "peer_a");
            return sa && sa->profiles[0].sync_runs > a_s2 &&
                   sa->profiles[0].state == app::DaemonProfileState::Idle &&
                   sa->profiles[0].dirty_paths_count == 0U;
        },
        15s));
    ASSERT_TRUE(app::trigger_daemon_session_sync(*session_b, "peer_b", true)
                    .has_value());
    EXPECT_FALSE(std::filesystem::exists(dir_b / "large_2mb.bin"));
    EXPECT_FALSE(std::filesystem::exists(dir_b / "hello.md"));

    app::stop_daemon_session(*session_a);
    app::stop_daemon_session(*session_b);
}

TEST(DaemonEngineTest,
     ConfigTomlHotReloadUpdatesIntervalAutomaticallyWithoutReloadIpc) {
    auto setup = TwoPeerSetup::create(
        "kasumi-daemon-hotreload-", app::KeyStorage::File, 15U);
    app::DaemonOptions opts;
    opts.watch_debounce = 80ms;
    opts.config_poll_interval = 100ms;
    opts.full_scan_verification_interval = 10min;

    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() &&
               st->profiles[0].sync_interval_seconds == 15U;
    }));

    // Edit config.toml directly on disk without calling reload_running_daemon.
    const auto config_path = setup.env.app_data_dir / "config.toml";
    std::string toml = kasumi::test::read_text(config_path);
    const std::string needle = "sync_interval_seconds = 15";
    const auto pos = toml.find(needle);
    ASSERT_NE(pos, std::string::npos);
    toml.replace(pos, needle.size(), "sync_interval_seconds = 25");
    kasumi::test::write_text(config_path, toml);

    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && !st->profiles.empty() &&
                   st->profiles[0].sync_interval_seconds == 25U;
        },
        10s));

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     ConcurrentCliFsckAndInFlightCancelKeepDaemonHealthyAndConvergent) {
    auto setup = TwoPeerSetup::create(
        "kasumi-daemon-contention-", app::KeyStorage::File, 10U);
    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.config_poll_interval = 150ms;
    opts.full_scan_verification_interval = 10min;

    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;
    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    // 1. Live CLI fsck running concurrently with daemon sync + local write.
    kasumi::test::write_text(setup.peer_a_dir / "cli_contention.md",
                             "contention-payload");
    std::atomic<bool> fsck_done{false};
    std::thread fsck_thread([&] {
        static_cast<void>(app::execute(
            app::ExecutionInput{.request = {.operation = app::Operation::Fsck,
                                            .profile_name = "peer_a"},
                                .credentials = app::NoCredentials{},
                                .environment = setup.env}));
        fsck_done.store(true, std::memory_order_release);
    });
    static_cast<void>(
        app::trigger_daemon_session_sync(*session, "peer_a", false));
    fsck_thread.join();
    EXPECT_TRUE(fsck_done.load(std::memory_order_acquire));

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && !st->profiles.empty() &&
                   st->profiles[0].state == app::DaemonProfileState::Idle &&
                   st->profiles[0].dirty_paths_count == 0U;
        },
        15s));
    EXPECT_NE(
        app::query_daemon_session_status(*session, "peer_a")->profiles[0].state,
        app::DaemonProfileState::NeedsAttention);

    // 2. In-flight cancel during a multi-chunk payload sync must keep the
    //    daemon healthy and allow clean convergence on the follow-up sync.
    const std::string payload(4U * 1024U * 1024U, 'C');
    kasumi::test::write_text(setup.peer_a_dir / "cancel_4mb.bin", payload);
    static_cast<void>(
        app::trigger_daemon_session_sync(*session, "peer_a", false));
    std::this_thread::sleep_for(20ms);
    EXPECT_TRUE(app::cancel_daemon_profile(setup.env, "peer_a").has_value());

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_a", true).has_value());
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && !st->profiles.empty() &&
                   st->profiles[0].state == app::DaemonProfileState::Idle &&
                   st->profiles[0].dirty_paths_count == 0U;
        },
        15s));
    EXPECT_NE(
        app::query_daemon_session_status(*session, "peer_a")->profiles[0].state,
        app::DaemonProfileState::NeedsAttention);

    ASSERT_TRUE(
        app::trigger_daemon_session_sync(*session, "peer_b", true).has_value());
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "cli_contention.md"),
              "contention-payload");
    EXPECT_EQ(kasumi::test::read_text(setup.peer_b_dir / "cancel_4mb.bin"),
              payload);

    app::stop_daemon_session(*session);
}

#ifdef _WIN32
TEST(DaemonEngineTest, VaultProfileAutoUnlocksAndSyncsWhenKeyAppearsInOsVault) {
    auto ws = kasumi::test::make_temp_workspace("kasumi-daemon-vault-recheck-");
    const app::ExecutionEnvironment env{
        kasumi::test::workspace_path(ws, "app")};
    const auto local_dir = kasumi::test::workspace_path(ws, "local");
    const auto remote_dir = kasumi::test::workspace_path(ws, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    kasumi::test::write_text(local_dir / "hello.txt", "vault-recheck");

    const std::string hex_key(64, 'a');
    ASSERT_TRUE(app::create_profile(
                    env,
                    app::Profile{.name = "vault_auto",
                                 .local_dir = local_dir,
                                 .remote_dir = remote_dir.string(),
                                 .key_storage = app::KeyStorage::Memory},
                    app::MasterKeyHex{hex_key})
                    .has_value());
    ASSERT_TRUE(app::execute(app::ExecutionInput{
                                 .request = {.operation = app::Operation::Sync,
                                             .profile_name = "vault_auto"},
                                 .credentials = app::MasterKeyHex{hex_key},
                                 .environment = env})
                    .has_value());

    {
        std::ofstream cfg(env.app_data_dir / "config.toml", std::ios::binary);
        cfg << "version = 1\n\n"
            << "[profiles.vault_auto]\n"
            << "local_dir = '" << kasumi::platform::path::to_utf8(local_dir)
            << "'\n"
            << "remote_dir = '" << kasumi::platform::path::to_utf8(remote_dir)
            << "'\n"
            << "min_history_depth = 5\n"
            << "min_history_age_hours = 6\n"
            << "key_storage = \"vault\"\n"
            << "sync_interval_seconds = 60\n";
    }

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.config_poll_interval = 200ms;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    // Without a key in Windows Credential Manager, profile starts Locked.
    ASSERT_TRUE(wait_until([&] {
        const auto st =
            app::query_daemon_session_status(*session, "vault_auto");
        return st && !st->profiles.empty() &&
               st->profiles[0].state == app::DaemonProfileState::Locked &&
               st->profiles[0].locked;
    }));

    // Write the key into OS Vault AFTER daemon startup without calling
    // reload().
    ASSERT_TRUE(app::set_profile_key(
                    env, "vault_auto", app::MasterKeyHex{hex_key}, true)
                    .has_value());

    // Daemon must automatically re-check OS Vault (~3s backoff), unlock, and
    // sync.
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "vault_auto");
            return st && !st->profiles.empty() && !st->profiles[0].locked &&
                   st->profiles[0].state == app::DaemonProfileState::Idle &&
                   st->profiles[0].sync_runs >= 1U;
        },
        15s));

    app::stop_daemon_session(*session);
    static_cast<void>(app::delete_profile(env, "vault_auto"));
}
#endif

TEST(DaemonEngineTest,
     ExtractsRcloneRemoteRateLimitsTransientlyAndStaggersStartup) {
    using app::Error;
    using app::ErrorCode;
    namespace dd = app::daemon_detail;

    EXPECT_EQ(dd::extract_rclone_remote_name("kasumi:kasumi/Pictures"),
              std::optional<std::string_view>{"kasumi"});
    EXPECT_EQ(dd::extract_rclone_remote_name("gdrive:notes"),
              std::optional<std::string_view>{"gdrive"});
    EXPECT_FALSE(dd::extract_rclone_remote_name("D:\\Pictures").has_value());
    EXPECT_FALSE(dd::extract_rclone_remote_name("C:/work/notes").has_value());
    EXPECT_FALSE(dd::extract_rclone_remote_name("/tmp/local_dir").has_value());
    EXPECT_FALSE(dd::extract_rclone_remote_name("/tmp/with:colon").has_value());

    EXPECT_TRUE(dd::is_transient_sync_error(Error{
        .code = ErrorCode::SynchronizationFailure,
        .detail = "googleapi: Error 403: userRateLimitExceeded",
    }));
    EXPECT_TRUE(dd::is_transient_sync_error(Error{
        .code = ErrorCode::PlanFailure,
        .detail = "HTTP 429 Too Many Requests; throttled by remote",
    }));

    auto setup = TwoPeerSetup::create(
        "kasumi-daemon-stagger-", app::KeyStorage::File, 300U);
    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    opts.startup_stagger = 6s;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    const auto st = app::query_daemon_session_status(*session);
    ASSERT_TRUE(st.has_value());
    ASSERT_EQ(st->profiles.size(), 2U);
    ASSERT_TRUE(st->profiles[0].next_sync_at.has_value());
    ASSERT_TRUE(st->profiles[1].next_sync_at.has_value());
    EXPECT_GE(*st->profiles[1].next_sync_at - *st->profiles[0].next_sync_at, 4);

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     ExecuteWarmAndFastPollBindTransportAndConfigUnderLockAcrossRemoteSwitch) {
    namespace dd = app::daemon_detail;
    auto workspace = kasumi::test::make_temp_workspace("kasumi-remote-bind-");
    const auto env_dir = kasumi::test::workspace_path(workspace, "app");
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_a = kasumi::test::workspace_path(workspace, "remote-a");
    const auto remote_b = kasumi::test::workspace_path(workspace, "remote-b");
    const auto remote_c = kasumi::test::workspace_path(workspace, "remote-c");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_a);
    const std::string hex_key(64, '5');
    const app::ExecutionEnvironment env{.app_data_dir = env_dir};

    app::Profile profile{
        .name = "bindtest",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_a),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 60U,
    };
    ASSERT_TRUE(app::create_profile(env, profile, app::MasterKeyHex{hex_key})
                    .has_value());

    kasumi::test::write_text(local_dir / "seed.txt", "initial-payload");
    const auto init_sync = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "bindtest"},
                            .credentials = app::NoCredentials{},
                            .environment = env});
    ASSERT_TRUE(init_sync.has_value()) << init_sync.error().detail;

    const auto runtime_a = kasumi::runtime::resolve(
        env_dir, "bindtest", kasumi::runtime::AccessMode::ReadOnly, false);
    ASSERT_TRUE(runtime_a.has_value());
    const auto key_bytes =
        kasumi::runtime::vault::read_only(runtime_a->key_path);
    ASSERT_TRUE(key_bytes.has_value());
    const auto observe_remote = [&](const std::filesystem::path& remote_path) {
        auto tr = kasumi::transport::open_transport(remote_path.string());
        EXPECT_TRUE(tr.has_value());
        return app::observation::history::observe(
            *tr, *key_bytes, runtime_a->database_path.parent_path(), false);
    };
    const auto obs_a0 = observe_remote(remote_a);
    ASSERT_TRUE(obs_a0.has_value()) << obs_a0.error().detail;
    const auto heads_a0 = obs_a0->logical_heads;

    // Seed remote_b as a mirror of remote_a before switching.
    std::filesystem::copy(
        remote_a,
        remote_b,
        std::filesystem::copy_options::recursive |
            std::filesystem::copy_options::overwrite_existing);

    // 1. Pre-warmed transport bound to A; fast_poll succeeds while config==A.
    auto borrowed_a = kasumi::transport::open_transport(remote_a.string());
    ASSERT_TRUE(borrowed_a.has_value());
    const auto binding_a = app::detail::make_transport_binding(*runtime_a);
    app::observation::LocalObservationSession warm_obs{
        .database_path = runtime_a->database_path};
    app::observation::refresh_warm_session_db_stamp(warm_obs,
                                                    runtime_a->database_path);
    const auto fast_ok = dd::try_fast_remote_noop_poll(env,
                                                       "bindtest",
                                                       *runtime_a,
                                                       *borrowed_a,
                                                       binding_a,
                                                       *key_bytes,
                                                       warm_obs,
                                                       false,
                                                       {});
    EXPECT_EQ(fast_ok.verdict, dd::FastPollVerdict::NoChanges)
        << fast_ok.reason;
    EXPECT_FALSE(fast_ok.config_changed);
    ASSERT_TRUE(warm_obs.accepted_frontier.has_value());
    EXPECT_FALSE(warm_obs.accepted_frontier->head_object_id.empty());
    EXPECT_EQ(warm_obs.accepted_frontier->history_root, obs_a0->history_root);

    const auto repeat_poll = [&] {
        return dd::try_fast_remote_noop_poll(env,
                                             "bindtest",
                                             *runtime_a,
                                             *borrowed_a,
                                             binding_a,
                                             *key_bytes,
                                             warm_obs,
                                             false,
                                             {});
    };
    EXPECT_EQ(repeat_poll().verdict, dd::FastPollVerdict::NoChanges);

    const auto db_stamp =
        std::filesystem::last_write_time(runtime_a->database_path);
    std::filesystem::last_write_time(runtime_a->database_path,
                                     db_stamp - std::chrono::seconds{10});
    const auto fast_modified = repeat_poll();
    EXPECT_EQ(fast_modified.verdict, dd::FastPollVerdict::FullSyncRequired);
    EXPECT_EQ(fast_modified.reason, "local database modified externally");
    EXPECT_FALSE(warm_obs.accepted_frontier.has_value());

    // Edit profile from A to B while worker still holds borrowed_a / binding_a.
    profile.remote_dir = kasumi::platform::path::to_utf8(remote_b);
    ASSERT_TRUE(app::update_profile(env, profile, false).has_value());
    kasumi::test::write_text(local_dir / "change-b.txt", "sync-to-b");

    // Fast poll must notice the disk change under lock without accepting A.
    const auto fast_switched = dd::try_fast_remote_noop_poll(env,
                                                             "bindtest",
                                                             *runtime_a,
                                                             *borrowed_a,
                                                             binding_a,
                                                             *key_bytes,
                                                             warm_obs,
                                                             false,
                                                             {});
    EXPECT_EQ(fast_switched.verdict, dd::FastPollVerdict::FullSyncRequired);
    EXPECT_TRUE(fast_switched.config_changed);
    EXPECT_TRUE(warm_obs.history_reads.anchors.empty());
    EXPECT_TRUE(warm_obs.history_reads.observed_head_identifiers.empty());
    EXPECT_TRUE(warm_obs.cache.empty());

    // Execute warm sync with stale borrowed_a/binding_a: must reject A and sync
    // B.
    app::history_storage::CommitCache commit_cache;
    app::detail::WarmExecutionContext warm_ctx{
        .borrowed_transport = &*borrowed_a,
        .borrowed_transport_binding = binding_a,
        .warm_observation = &warm_obs,
        .commit_cache = &commit_cache,
        .origin_daemon = true,
    };
    const auto sync_b = app::detail::execute_warm(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "bindtest"},
                            .credentials = app::MasterKeyBytes{*key_bytes},
                            .environment = env},
        warm_ctx);
    ASSERT_TRUE(sync_b.has_value()) << sync_b.error().detail;
    EXPECT_TRUE(warm_ctx.borrowed_transport_rejected);

    const auto obs_a_after = observe_remote(remote_a);
    ASSERT_TRUE(obs_a_after.has_value());
    EXPECT_EQ(obs_a_after->logical_heads, heads_a0);

    const auto obs_b_after = observe_remote(remote_b);
    ASSERT_TRUE(obs_b_after.has_value());
    EXPECT_NE(obs_b_after->logical_heads, heads_a0);
    EXPECT_NE(kasumi::find_row(obs_b_after->effective_tree, "change-b.txt"),
              nullptr);

    // 2. Without a pre-warmed transport: switch B -> C after initial setup and
    // confirm execute_warm resolves C under lock while leaving B untouched.
    const auto heads_b_before = obs_b_after->logical_heads;
    std::filesystem::copy(
        remote_b,
        remote_c,
        std::filesystem::copy_options::recursive |
            std::filesystem::copy_options::overwrite_existing);
    profile.remote_dir = kasumi::platform::path::to_utf8(remote_c);
    ASSERT_TRUE(app::update_profile(env, profile, false).has_value());
    kasumi::test::write_text(local_dir / "change-c.txt", "sync-to-c");

    app::detail::WarmExecutionContext fresh_warm_ctx{
        .borrowed_transport = nullptr,
        .warm_observation = &warm_obs,
        .origin_daemon = true,
    };
    const auto sync_c = app::detail::execute_warm(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "bindtest"},
                            .credentials = app::MasterKeyBytes{*key_bytes},
                            .environment = env},
        fresh_warm_ctx);
    ASSERT_TRUE(sync_c.has_value()) << sync_c.error().detail;
    EXPECT_FALSE(fresh_warm_ctx.borrowed_transport_rejected);

    const auto obs_b_untouched = observe_remote(remote_b);
    ASSERT_TRUE(obs_b_untouched.has_value());
    EXPECT_EQ(obs_b_untouched->logical_heads, heads_b_before);

    const auto obs_c_after = observe_remote(remote_c);
    ASSERT_TRUE(obs_c_after.has_value());
    EXPECT_NE(obs_c_after->logical_heads, heads_b_before);
    EXPECT_NE(kasumi::find_row(obs_c_after->effective_tree, "change-c.txt"),
              nullptr);
}

TEST(DaemonEngineTest,
     PreservesDifferentPathEventArrivingDuringPostSyncPruneWithZeroInterval) {
    namespace dd = app::daemon_detail;
    auto workspace =
        kasumi::test::make_temp_workspace("kasumi-prune-diff-path-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '6');

    app::Profile profile{
        .name = "peer_a",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 0U,
    };
    ASSERT_TRUE(app::create_profile(env, profile, app::MasterKeyHex{hex_key})
                    .has_value());
    kasumi::test::write_text(local_dir / "seed.txt", "initial-seed");
    const auto init_sync = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "peer_a"},
                            .credentials = app::NoCredentials{},
                            .environment = env});
    ASSERT_TRUE(init_sync.has_value()) << init_sync.error().detail;

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    std::atomic<bool> injected{false};

    {
        dd::testing::ScopedPostSyncPruneHook hook(
            [&](app::DaemonSessionState& state, std::string_view name) {
                if (name != "peer_a" || injected.exchange(true)) {
                    return;
                }
                kasumi::test::write_text(local_dir / "concurrent_b.txt",
                                         "from-prune-window");
                dd::testing::handle_watch_event_for_testing(
                    state,
                    "peer_a",
                    kasumi::platform::WatchEvent{.relative_path =
                                                     "concurrent_b.txt"});
            });

        ASSERT_TRUE(app::trigger_daemon_session_sync(*session, "peer_a", true)
                        .has_value());
        EXPECT_TRUE(injected.load(std::memory_order_acquire));

        ASSERT_TRUE(wait_until(
            [&] {
                const auto st =
                    app::query_daemon_session_status(*session, "peer_a");
                return st && !st->profiles.empty() &&
                       st->profiles[0].sync_runs >= 2U &&
                       st->profiles[0].state == app::DaemonProfileState::Idle &&
                       st->profiles[0].dirty_paths_count == 0U;
            },
            15s));

        app::stop_daemon_session(*session);
    }

    const auto runtime =
        kasumi::runtime::resolve(env.app_data_dir,
                                 "peer_a",
                                 kasumi::runtime::AccessMode::ReadOnly,
                                 false);
    ASSERT_TRUE(runtime.has_value());
    const auto key_bytes = kasumi::runtime::vault::read_only(runtime->key_path);
    ASSERT_TRUE(key_bytes.has_value());
    auto tr = kasumi::transport::open_transport(remote_dir.string());
    ASSERT_TRUE(tr.has_value());
    const auto obs = app::observation::history::observe(
        *tr, *key_bytes, runtime->database_path.parent_path(), false);
    ASSERT_TRUE(obs.has_value()) << obs.error().detail;
    EXPECT_NE(kasumi::find_row(obs->effective_tree, "concurrent_b.txt"),
              nullptr);
}

TEST(DaemonEngineTest,
     PreservesSamePathReeditedDuringPostSyncPruneWithZeroInterval) {
    namespace dd = app::daemon_detail;
    auto setup = TwoPeerSetup::create(
        "kasumi-prune-same-path-", app::KeyStorage::File, 0U);

    const std::string v1_payload = "v1";
    const std::string v2_payload = "v2-same-path-modified-in-prune-window";
    kasumi::test::write_text(setup.peer_b_dir / "shared.txt", v1_payload);
    const auto push_b = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "peer_b"},
                            .credentials = app::NoCredentials{},
                            .environment = setup.env});
    ASSERT_TRUE(push_b.has_value()) << push_b.error().detail;

    auto profiles = app::list_profiles(setup.env);
    ASSERT_TRUE(profiles.has_value());
    for (auto& p : *profiles) {
        if (p.name == "peer_b") {
            p.paused = true;
            ASSERT_TRUE(app::update_profile(setup.env, p, false).has_value());
        }
    }

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    std::atomic<bool> injected{false};

    {
        dd::testing::ScopedPostSyncPruneHook hook(
            [&](app::DaemonSessionState& state, std::string_view name) {
                if (name != "peer_a" || injected.exchange(true)) {
                    return;
                }
                kasumi::test::write_text(setup.peer_a_dir / "shared.txt",
                                         v2_payload);
                dd::testing::handle_watch_event_for_testing(
                    state,
                    "peer_a",
                    kasumi::platform::WatchEvent{.relative_path =
                                                     "shared.txt"});
            });

        ASSERT_TRUE(app::trigger_daemon_session_sync(*session, "peer_a", true)
                        .has_value());
        EXPECT_TRUE(injected.load(std::memory_order_acquire));

        ASSERT_TRUE(wait_until(
            [&] {
                const auto st =
                    app::query_daemon_session_status(*session, "peer_a");
                return st && !st->profiles.empty() &&
                       st->profiles[0].sync_runs >= 2U &&
                       st->profiles[0].state == app::DaemonProfileState::Idle &&
                       st->profiles[0].dirty_paths_count == 0U;
            },
            15s));

        app::stop_daemon_session(*session);
    }

    const auto runtime =
        kasumi::runtime::resolve(setup.env.app_data_dir,
                                 "peer_a",
                                 kasumi::runtime::AccessMode::ReadOnly,
                                 false);
    ASSERT_TRUE(runtime.has_value());
    const auto key_bytes = kasumi::runtime::vault::read_only(runtime->key_path);
    ASSERT_TRUE(key_bytes.has_value());
    auto tr = kasumi::transport::open_transport(setup.remote_dir.string());
    ASSERT_TRUE(tr.has_value());
    const auto obs = app::observation::history::observe(
        *tr, *key_bytes, runtime->database_path.parent_path(), false);
    ASSERT_TRUE(obs.has_value()) << obs.error().detail;
    const auto* row = kasumi::find_row(obs->effective_tree, "shared.txt");
    ASSERT_NE(row, nullptr);
    EXPECT_EQ(row->size, v2_payload.size());
}

TEST(DaemonEngineTest,
     PreservesWatcherOverflowArrivingDuringPostSyncPruneWithZeroInterval) {
    namespace dd = app::daemon_detail;
    auto workspace =
        kasumi::test::make_temp_workspace("kasumi-prune-overflow-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '6');

    app::Profile profile{
        .name = "peer_a",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 0U,
    };
    ASSERT_TRUE(app::create_profile(env, profile, app::MasterKeyHex{hex_key})
                    .has_value());
    kasumi::test::write_text(local_dir / "seed.txt", "initial-seed");
    const auto init_sync = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "peer_a"},
                            .credentials = app::NoCredentials{},
                            .environment = env});
    ASSERT_TRUE(init_sync.has_value()) << init_sync.error().detail;

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    std::atomic<bool> injected{false};

    {
        dd::testing::ScopedPostSyncPruneHook hook(
            [&](app::DaemonSessionState& state, std::string_view name) {
                if (name != "peer_a" || injected.exchange(true)) {
                    return;
                }
                kasumi::test::write_text(local_dir / "overflow_file.txt",
                                         "overflow-payload");
                dd::testing::handle_watch_event_for_testing(
                    state,
                    "peer_a",
                    kasumi::platform::WatchEvent{.overflow = true});
            });

        ASSERT_TRUE(app::trigger_daemon_session_sync(*session, "peer_a", true)
                        .has_value());
        EXPECT_TRUE(injected.load(std::memory_order_acquire));

        ASSERT_TRUE(wait_until(
            [&] {
                const auto st =
                    app::query_daemon_session_status(*session, "peer_a");
                return st && !st->profiles.empty() &&
                       st->profiles[0].sync_runs >= 2U &&
                       st->profiles[0].state == app::DaemonProfileState::Idle &&
                       st->profiles[0].dirty_paths_count == 0U;
            },
            15s));

        app::stop_daemon_session(*session);
    }

    const auto runtime =
        kasumi::runtime::resolve(env.app_data_dir,
                                 "peer_a",
                                 kasumi::runtime::AccessMode::ReadOnly,
                                 false);
    ASSERT_TRUE(runtime.has_value());
    const auto key_bytes = kasumi::runtime::vault::read_only(runtime->key_path);
    ASSERT_TRUE(key_bytes.has_value());
    auto tr = kasumi::transport::open_transport(remote_dir.string());
    ASSERT_TRUE(tr.has_value());
    const auto obs = app::observation::history::observe(
        *tr, *key_bytes, runtime->database_path.parent_path(), false);
    ASSERT_TRUE(obs.has_value()) << obs.error().detail;
    EXPECT_NE(kasumi::find_row(obs->effective_tree, "overflow_file.txt"),
              nullptr);
}

TEST(
    DaemonEngineTest,
    ConcurrentPauseAndResumeInvertedCompletionAgreeAcrossDiskStatusAndScheduler) {
    namespace dd = app::daemon_detail;
    auto workspace =
        kasumi::test::make_temp_workspace("kasumi-pause-resume-race-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '4');

    app::Profile profile{
        .name = "peer_a",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 0U,
    };
    ASSERT_TRUE(app::create_profile(env, profile, app::MasterKeyHex{hex_key})
                    .has_value());
    kasumi::test::write_text(local_dir / "seed.txt", "initial-seed");
    const auto init_sync = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "peer_a"},
                            .credentials = app::NoCredentials{},
                            .environment = env});
    ASSERT_TRUE(init_sync.has_value()) << init_sync.error().detail;

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.config_poll_interval = 60s;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() && st->profiles[0].watcher_active;
    }));

    // Direction 1: pause persists paused=true, suspends, resume completes with
    // paused=false, then suspended pause finishes. Immediately, TOML, status,
    // watcher, and scheduler must all agree that peer_a is NOT paused.
    {
        std::mutex mu;
        std::condition_variable cv;
        bool suspend_pause = true;
        bool pause_persisted = false;
        bool release_pause = false;

        dd::testing::ScopedPauseResumeAfterPersistHook hook(
            [&](std::string_view name, bool persisted_paused) {
                if (name != "peer_a" || !persisted_paused) {
                    return;
                }
                std::unique_lock lock(mu);
                if (!suspend_pause) {
                    return;
                }
                suspend_pause = false;
                pause_persisted = true;
                cv.notify_all();
                cv.wait(lock, [&] {
                    return release_pause;
                });
            });

        std::expected<void, app::DaemonError> pause_res;
        std::thread pause_thread([&] {
            pause_res = app::pause_daemon_session_profile(*session, "peer_a");
        });

        {
            std::unique_lock lock(mu);
            ASSERT_TRUE(cv.wait_for(lock, 5s, [&] {
                return pause_persisted;
            }));
        }

        const auto resume_res =
            app::resume_daemon_session_profile(*session, "peer_a");
        ASSERT_TRUE(resume_res.has_value()) << resume_res.error().detail;

        {
            std::lock_guard lock(mu);
            release_pause = true;
        }
        cv.notify_all();
        pause_thread.join();
        ASSERT_TRUE(pause_res.has_value()) << pause_res.error().detail;
    }

    {
        const auto profs = app::list_profiles(env);
        ASSERT_TRUE(profs && profs->size() == 1U);
        EXPECT_FALSE((*profs)[0].paused);

        const auto st = app::query_daemon_session_status(*session, "peer_a");
        ASSERT_TRUE(st && st->profiles.size() == 1U);
        EXPECT_FALSE(st->profiles[0].paused);
        EXPECT_NE(st->profiles[0].state, app::DaemonProfileState::Paused);
        EXPECT_TRUE(st->profiles[0].watcher_active);
        const auto runs_before = st->profiles[0].sync_runs;

        kasumi::test::write_text(local_dir / "active_after_race.txt",
                                 "should-sync");
        ASSERT_TRUE(wait_until(
            [&] {
                const auto cur =
                    app::query_daemon_session_status(*session, "peer_a");
                return cur && !cur->profiles.empty() &&
                       cur->profiles[0].sync_runs > runs_before &&
                       cur->profiles[0].state == app::DaemonProfileState::Idle;
            },
            15s));
    }

    // Direction 2: resume persists paused=false, suspends, pause completes with
    // paused=true, then suspended resume finishes. Immediately, TOML, status,
    // watcher, and scheduler must all agree that peer_a IS paused.
    {
        std::mutex mu;
        std::condition_variable cv;
        bool suspend_resume = true;
        bool resume_persisted = false;
        bool release_resume = false;

        dd::testing::ScopedPauseResumeAfterPersistHook hook(
            [&](std::string_view name, bool persisted_paused) {
                if (name != "peer_a" || persisted_paused) {
                    return;
                }
                std::unique_lock lock(mu);
                if (!suspend_resume) {
                    return;
                }
                suspend_resume = false;
                resume_persisted = true;
                cv.notify_all();
                cv.wait(lock, [&] {
                    return release_resume;
                });
            });

        std::expected<void, app::DaemonError> resume_res;
        std::thread resume_thread([&] {
            resume_res = app::resume_daemon_session_profile(*session, "peer_a");
        });

        {
            std::unique_lock lock(mu);
            ASSERT_TRUE(cv.wait_for(lock, 5s, [&] {
                return resume_persisted;
            }));
        }

        const auto pause_res =
            app::pause_daemon_session_profile(*session, "peer_a");
        ASSERT_TRUE(pause_res.has_value()) << pause_res.error().detail;

        {
            std::lock_guard lock(mu);
            release_resume = true;
        }
        cv.notify_all();
        resume_thread.join();
        ASSERT_TRUE(resume_res.has_value()) << resume_res.error().detail;
    }

    {
        const auto profs = app::list_profiles(env);
        ASSERT_TRUE(profs && profs->size() == 1U);
        EXPECT_TRUE((*profs)[0].paused);

        const auto st = app::query_daemon_session_status(*session, "peer_a");
        ASSERT_TRUE(st && st->profiles.size() == 1U);
        EXPECT_TRUE(st->profiles[0].paused);
        EXPECT_EQ(st->profiles[0].state, app::DaemonProfileState::Paused);
        EXPECT_FALSE(st->profiles[0].watcher_active);
        const auto runs_before = st->profiles[0].sync_runs;

        kasumi::test::write_text(local_dir / "ignored_while_paused.txt",
                                 "must-not-sync");
        std::this_thread::sleep_for(300ms);
        const auto after = app::query_daemon_session_status(*session, "peer_a");
        ASSERT_TRUE(after && !after->profiles.empty());
        EXPECT_EQ(after->profiles[0].sync_runs, runs_before);
        EXPECT_TRUE(after->profiles[0].paused);
        EXPECT_EQ(after->profiles[0].state, app::DaemonProfileState::Paused);
    }

    app::stop_daemon_session(*session);
}

TEST(
    DaemonEngineTest,
    SyncWaitReturnsPromptlyWhenPausedBetweenAdmissionAndDispatchAndResumesCleanly) {
    namespace dd = app::daemon_detail;
    auto workspace =
        kasumi::test::make_temp_workspace("kasumi-sync-wait-pause-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '3');

    app::Profile profile{
        .name = "peer_a",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 0U,
    };
    ASSERT_TRUE(app::create_profile(env, profile, app::MasterKeyHex{hex_key})
                    .has_value());
    kasumi::test::write_text(local_dir / "seed.txt", "initial-seed");
    const auto init_sync = app::execute(
        app::ExecutionInput{.request = {.operation = app::Operation::Sync,
                                        .profile_name = "peer_a"},
                            .credentials = app::NoCredentials{},
                            .environment = env});
    ASSERT_TRUE(init_sync.has_value()) << init_sync.error().detail;

    app::DaemonOptions opts;
    opts.watch_debounce = 50ms;
    opts.watch_max_wait = 150ms;
    opts.enable_ipc_server = true;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    {
        std::atomic<bool> paused_once{false};
        dd::testing::ScopedAfterSyncAdmitHook admit_hook(
            [&](app::DaemonSessionState& state, std::string_view name) {
                if (name == "peer_a" && !paused_once.exchange(true)) {
                    const auto paused =
                        dd::pause_session_state(state, "peer_a");
                    EXPECT_TRUE(paused.has_value()) << paused.error().detail;
                }
            });

        const auto started = std::chrono::steady_clock::now();
        const auto sync_res = app::trigger_daemon_sync(env, "peer_a", true);
        const auto elapsed = std::chrono::steady_clock::now() - started;

        EXPECT_TRUE(paused_once.load(std::memory_order_acquire));
        EXPECT_LT(elapsed, 5s);
        ASSERT_TRUE(sync_res.has_value()) << sync_res.error().detail;
        EXPECT_FALSE(sync_res->completed);
        ASSERT_EQ(sync_res->failures.size(), 1U);
        EXPECT_EQ(sync_res->failures[0].first, "peer_a");
        EXPECT_NE(sync_res->failures[0].second.find("paused"),
                  std::string::npos);

        const auto st = app::query_daemon_session_status(*session, "peer_a");
        ASSERT_TRUE(st && !st->profiles.empty());
        EXPECT_TRUE(st->profiles[0].paused);
        EXPECT_EQ(st->profiles[0].sync_runs, 0U);
    }

    ASSERT_TRUE(app::resume_daemon_profile(env, "peer_a").has_value());
    kasumi::test::write_text(local_dir / "after_resume.txt", "sync-now");
    const auto resumed_sync = app::trigger_daemon_sync(env, "peer_a", true);
    ASSERT_TRUE(resumed_sync.has_value()) << resumed_sync.error().detail;
    EXPECT_TRUE(resumed_sync->completed);
    EXPECT_TRUE(resumed_sync->failures.empty());

    const auto after = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(after && !after->profiles.empty());
    EXPECT_GE(after->profiles[0].sync_runs, 1U);

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     ConcurrentStopDaemonSessionCallsSerializeSchedulerJoinWithoutCrash) {
    for (int iter = 0; iter < 5; ++iter) {
        auto workspace = kasumi::test::make_temp_workspace(
            "kasumi-stop-join-race-" + std::to_string(iter));
        const app::ExecutionEnvironment env{
            .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
        app::DaemonOptions opts;
        opts.enable_ipc_server = false;
        auto session = start_test_daemon(env, opts);
        ASSERT_TRUE(session.has_value()) << session.error().detail;

        constexpr std::ptrdiff_t kCallers = 4;
        std::barrier sync_point(kCallers);
        std::vector<std::thread> callers;
        callers.reserve(kCallers);
        for (std::ptrdiff_t i = 0; i < kCallers; ++i) {
            callers.emplace_back([&] {
                sync_point.arrive_and_wait();
                app::stop_daemon_session(*session);
            });
        }
        for (auto& caller : callers) {
            caller.join();
        }
        EXPECT_FALSE(app::is_daemon_session_running(*session));
    }
}

TEST(DaemonEngineTest, CancelledSyncClearsErrorAndDoesNotRestartImmediately) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-cancel-w07-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    app::Profile profile{
        .name = "peer_a",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = app::KeyStorage::File,
        .sync_interval_seconds = 3600U,
    };
    ASSERT_TRUE(app::create_profile(
                    env, profile, app::MasterKeyHex{std::string(64, '5')})
                    .has_value());
    kasumi::test::write_text(local_dir / "initial.txt", "hello");
    ASSERT_TRUE(app::execute(app::ExecutionInput{
                                 .request = {.operation = app::Operation::Sync,
                                             .profile_name = "peer_a"},
                                 .credentials = app::NoCredentials{},
                                 .environment = env})
                    .has_value());

    app::DaemonOptions opts;
    opts.watch_debounce = 5s;
    opts.watch_max_wait = 5s;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    std::atomic<bool> cancel_sent{false};
    app::daemon_detail::testing::ScopedAfterSyncAdmitHook admit_hook(
        [&](app::DaemonSessionState& state, std::string_view name) {
            if (name == "peer_a" && !cancel_sent.exchange(true)) {
                static_cast<void>(
                    app::daemon_detail::cancel_session_state(state, "peer_a"));
            }
        });

    kasumi::test::write_text(local_dir / "new.txt", "cancelled-upload");
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st =
                app::query_daemon_session_status(*session, "peer_a");
            return st && !st->profiles.empty() &&
                   st->profiles[0].dirty_paths_count > 0U;
        },
        5s));
    const auto st_before = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(st_before && !st_before->profiles.empty());
    const auto sync_runs_before = st_before->profiles[0].sync_runs;
    static_cast<void>(
        app::trigger_daemon_session_sync(*session, "peer_a", false));
    ASSERT_TRUE(wait_until([&] {
        const auto st = app::query_daemon_session_status(*session, "peer_a");
        return st && !st->profiles.empty() &&
               st->profiles[0].last_outcome == "cancelled";
    }));
    std::this_thread::sleep_for(250ms);
    const auto st = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(st && !st->profiles.empty());
    EXPECT_EQ(st->profiles[0].last_outcome, "cancelled");
    EXPECT_TRUE(st->profiles[0].last_error.empty());
    EXPECT_FALSE(st->profiles[0].busy);
    EXPECT_EQ(st->profiles[0].sync_runs, sync_runs_before);
    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest, BackoffStateMarksDiagnosticsUnhealthy) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-diag-backoff-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    std::filesystem::create_directories(local_dir);

    const app::Profile profile{
        .name = "broken_peer",
        .local_dir = local_dir,
        .remote_dir = "missing_remote_for_test:vault",
        .key_storage = app::KeyStorage::File,
        .rclone_config =
            kasumi::test::workspace_path(workspace, "missing-rclone.conf"),
        .watch_enabled = false,
        .sync_interval_seconds = 0U,
    };
    ASSERT_TRUE(app::create_profile(
                    env, profile, app::MasterKeyHex{std::string(64, '7')})
                    .has_value());

    app::DaemonOptions opts;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    const auto sync_res =
        app::trigger_daemon_session_sync(*session, "broken_peer", true);
    ASSERT_TRUE(sync_res.has_value());
    ASSERT_FALSE(sync_res->failures.empty());

    const auto status =
        app::query_daemon_session_status(*session, "broken_peer");
    ASSERT_TRUE(status.has_value());
    ASSERT_EQ(status->profiles.size(), 1U);
    EXPECT_EQ(status->profiles.front().state, app::DaemonProfileState::Backoff);
    EXPECT_GE(status->profiles.front().consecutive_failures, 1U);

    const auto diag = app::collect_diagnostics(env, "broken_peer", &*status);
    ASSERT_TRUE(diag.has_value()) << diag.error().detail;
    EXPECT_FALSE(diag->overall_ok);
    ASSERT_EQ(diag->profiles.size(), 1U);
    EXPECT_FALSE(diag->profiles.front().healthy);
    EXPECT_NE(diag->profiles.front().detail.find("daemon backoff:"),
              std::string::npos);

    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest, RetriesAfterBackoffWithoutWatcherOrPoll) {
    auto setup = TwoPeerSetup::create(
        "kasumi-backoff-retry-", app::KeyStorage::File, 0U);
    auto profiles = app::list_profiles(setup.env);
    ASSERT_TRUE(profiles);
    for (auto& profile : *profiles) {
        profile.watch_enabled = false;
        ASSERT_TRUE(app::update_profile(setup.env, profile));
    }
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(setup.remote_dir));
    ASSERT_TRUE(storage);
    kasumi::crypto::Key key{};
    key.fill(0x77);
    namespace hs = app::history_storage;
    namespace protocol = hs::maintenance_protocol;
    auto barrier = protocol::establish_barrier(
        *storage, hs::derive_remote_layout(key), setup.workspace->root);
    ASSERT_TRUE(barrier) << barrier.error().detail;

    app::DaemonOptions opts;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(setup.env, opts);
    ASSERT_TRUE(session) << session.error().detail;
    kasumi::test::write_text(setup.peer_a_dir / "retry.txt", "retry content");
    auto attempt = app::trigger_daemon_session_sync(*session, "peer_a", true);
    ASSERT_TRUE(attempt);
    ASSERT_FALSE(attempt->failures.empty());
    const auto failed = app::query_daemon_session_status(*session, "peer_a");
    ASSERT_TRUE(failed && !failed->profiles.empty());
    EXPECT_EQ(failed->profiles.front().state, app::DaemonProfileState::Backoff);
    ASSERT_TRUE(protocol::release_registration(*barrier));

    EXPECT_TRUE(wait_until(
        [&] {
            const auto status =
                app::query_daemon_session_status(*session, "peer_a");
            return status && !status->profiles.empty() &&
                   status->profiles.front().sync_runs >
                       failed->profiles.front().sync_runs &&
                   status->profiles.front().last_error.empty();
        },
        std::chrono::seconds{30}));
    app::stop_daemon_session(*session);
}

TEST(DaemonEngineTest,
     IdleCacheEvictionReleasesWarmObservationWithoutBreakingFastNoop) {
    auto workspace = kasumi::test::make_temp_workspace("kasumi-idle-evict-");
    const app::ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const std::string hex_key(64, '4');

    ASSERT_TRUE(
        app::create_profile(
            env,
            app::Profile{
                .name = "main",
                .local_dir = local_dir,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = app::KeyStorage::File,
                .sync_interval_seconds = 10U,
            },
            app::MasterKeyHex{hex_key})
            .has_value());
    kasumi::test::write_text(local_dir / "doc.txt", "hello");
    const auto init_sync = app::execute(app::ExecutionInput{
        .request = {.operation = app::Operation::Sync, .profile_name = "main"},
        .credentials = app::NoCredentials{},
        .environment = env});
    ASSERT_TRUE(init_sync.has_value())
        << (init_sync ? std::string{} : init_sync.error().detail);

    app::DaemonOptions opts;
    opts.watch_debounce = 100ms;
    opts.warm_cache_idle_ttl = 500ms;
    opts.warm_transport_idle_ttl = 500ms;
    opts.full_scan_verification_interval = 10min;
    opts.enable_ipc_server = false;
    auto session = start_test_daemon(env, opts);
    ASSERT_TRUE(session.has_value()) << session.error().detail;

    // Wait for initial sync to populate warm observation cache and warm
    // transport.
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st = app::query_daemon_session_status(*session, "main");
            return st && st->profiles[0].sync_runs >= 1U &&
                   st->profiles[0].warm_cache_entries >= 1U;
        },
        15s));

    // After warm_cache_idle_ttl and warm_transport_idle_ttl elapse, both are
    // evicted.
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st = app::query_daemon_session_status(*session, "main");
            return st && st->profiles[0].warm_cache_entries == 0U &&
                   !st->profiles[0].warm_transport_active;
        },
        10s));

    const auto runs_before =
        app::query_daemon_session_status(*session, "main")
            ->profiles[0]
            .sync_runs;

    // Next timer-driven fast_noop poll still succeeds without an extra full
    // sync run!
    ASSERT_TRUE(wait_until(
        [&] {
            const auto st = app::query_daemon_session_status(*session, "main");
            return st && st->profiles[0].fast_noop_polls >= 1U;
        },
        20s));
    const auto final_st = app::query_daemon_session_status(*session, "main");
    ASSERT_TRUE(final_st.has_value());
    EXPECT_EQ(final_st->profiles[0].sync_runs, runs_before);
    EXPECT_GE(final_st->profiles[0].fast_noop_polls, 1U);

    app::stop_daemon_session(*session);
}

} // namespace
