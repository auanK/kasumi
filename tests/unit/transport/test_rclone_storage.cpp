#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/scoped_environment.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "transport/rclone/detail.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <gtest/gtest.h>
#include <httplib.h>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace rclone_detail = kasumi::transport::rclone_detail;

TEST(TransportTypesTest, ConnectionLossOrCancellationMakesMutationAmbiguous) {
    using kasumi::transport::Error;
    using kasumi::transport::ErrorCode;
    EXPECT_TRUE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::Io}));
    EXPECT_TRUE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::Timeout}));
    EXPECT_TRUE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::Cancelled}));
    EXPECT_FALSE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::PermissionDenied}));
    EXPECT_FALSE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::InvalidContext}));
    EXPECT_FALSE(kasumi::transport::mutation_result_is_ambiguous(
        Error{.code = ErrorCode::ProtocolFailure}));
}

TEST(RcloneStorageTest, ParsesRelativePathsWithoutRemotePrefix) {
    const auto result = rclone_detail::parse_list_response(
        R"({"list":[{"Path":"history/heads/example"},{"Path":"history/commits/example/object"}]})");
    ASSERT_TRUE(result.has_value());
    const std::vector<std::string> expected{"history/commits/example/object",
                                            "history/heads/example"};
    EXPECT_EQ(*result, expected);
}

TEST(RcloneStorageTest, RejectsUnsafeAndDuplicatePaths) {
    for (const auto path :
         {"/history/object", "history/../object", "history\\object"}) {
        const auto json =
            std::string{"{\"list\":[{\"Path\":\""} + path + "\"}]}";
        const auto result = rclone_detail::parse_list_response(json);
        ASSERT_FALSE(result.has_value()) << path;
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::ProtocolFailure);
    }

    const auto result = rclone_detail::parse_list_response(
        R"({"list":[{"Path":"history/object"},{"Path":"history/object"}]})");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
}

TEST(RcloneStorageTest, ParsesRfc3339TimestampsAccurately) {
    const auto parse_time =
        [](std::string_view mod_time) -> std::optional<std::int64_t> {
        const auto json =
            std::string{R"({"list":[{"Path":"obj","Size":1,"ModTime":")"} +
            std::string{mod_time} + "\"}]}";
        const auto parsed = rclone_detail::parse_list_metadata_response(json);
        EXPECT_TRUE(parsed.has_value());
        if (!parsed || parsed->empty()) {
            return std::nullopt;
        }
        return parsed->front().modified_at_unix;
    };
    EXPECT_EQ(parse_time("1970-01-01T00:00:00Z"),
              std::optional<std::int64_t>{0});
    EXPECT_EQ(parse_time("2024-02-29T23:59:59.987654321Z"),
              std::optional<std::int64_t>{1709251199});
    EXPECT_EQ(parse_time("2025-05-01T12:00:00+02:00"),
              std::optional<std::int64_t>{1746093600});
    EXPECT_EQ(parse_time("2025-05-01T06:30:00-03:30"),
              std::optional<std::int64_t>{1746093600});

    for (const auto* invalid : {"",
                                "2024-02-29",
                                "2023-02-29T00:00:00Z",
                                "2024-13-01T00:00:00Z",
                                "2024-01-32T00:00:00Z",
                                "2024-01-01T24:00:00Z",
                                "2024-01-01 00:00:00Z",
                                "2024-01-01T00:00:00+25:00",
                                "2024-01-01T00:00:00"}) {
        EXPECT_FALSE(parse_time(invalid).has_value()) << invalid;
    }
}

TEST(RcloneStorageTest, ParsesListMetadataWithSizesAndTimestamps) {
    const auto parsed = rclone_detail::parse_list_metadata_response(R"({
        "list": [
            {"Path": "zeta", "Size": 42, "ModTime": "2025-05-01T12:00:00Z"},
            {"Path": "alpha", "Size": -1, "ModTime": "not-a-date"},
            {"Path": "beta", "Size": 0}
        ]
    })");
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    ASSERT_EQ(parsed->size(), 3U);

    EXPECT_EQ((*parsed)[0].identifier, "alpha");
    EXPECT_FALSE((*parsed)[0].size.has_value());
    EXPECT_FALSE((*parsed)[0].modified_at_unix.has_value());

    EXPECT_EQ((*parsed)[1].identifier, "beta");
    EXPECT_EQ((*parsed)[1].size, std::optional<std::uint64_t>{0});
    EXPECT_FALSE((*parsed)[1].modified_at_unix.has_value());

    EXPECT_EQ((*parsed)[2].identifier, "zeta");
    EXPECT_EQ((*parsed)[2].size, std::optional<std::uint64_t>{42});
    EXPECT_EQ((*parsed)[2].modified_at_unix,
              std::optional<std::int64_t>{1746100800});

    const auto dup = rclone_detail::parse_list_metadata_response(
        R"({"list":[{"Path":"a","Size":1},{"Path":"a","Size":2}]})");
    ASSERT_FALSE(dup.has_value());
    EXPECT_EQ(dup.error().code, kasumi::transport::ErrorCode::ProtocolFailure);

    const auto traversal = rclone_detail::parse_list_metadata_response(
        R"({"list":[{"Path":"../a","Size":1}]})");
    ASSERT_FALSE(traversal.has_value());
    EXPECT_EQ(traversal.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
}

namespace {

std::optional<std::string>
environment_value(const rclone_detail::ChildEnvironment& environment,
                  std::string_view name) {
    for (const auto& [candidate, value] : environment) {
        if (candidate == name) {
            return value;
        }
    }
    return std::nullopt;
}

TEST(RcloneSessionTest, RemovesKasumiSecretsFromChildEnvironment) {
    auto master = kasumi::test::scoped_environment_variable("KASUMI_MASTER_KEY",
                                                            "master-secret");
    auto password = kasumi::test::scoped_environment_variable(
        "KASUMI_PASSWORD", "password-secret");
    auto salt = kasumi::test::scoped_environment_variable("KASUMI_PASSWORD2",
                                                          "salt-secret");
    auto future = kasumi::test::scoped_environment_variable(
        "KASUMI_FUTURE_SECRET", "future-secret");
    auto inherited_rc = kasumi::test::scoped_environment_variable(
        "RCLONE_RC_PASS", "inherited-rc-secret");
    auto ambient_rclone_secret = kasumi::test::scoped_environment_variable(
        "RCLONE_DRIVE_TOKEN", "ambient-drive-token");
    auto ambient_rc_no_auth =
        kasumi::test::scoped_environment_variable("RCLONE_RC_NO_AUTH", "true");
    auto ambient_config = kasumi::test::scoped_environment_variable(
        "RCLONE_CONFIG", "/tmp/allowed-ambient.conf");

    rclone_detail::State state;
    state.port = 4321;
    state.username = "ephemeral-user";
    state.password = "ephemeral-password";
    state.base_url = "/ephemeral-base";
    const auto result = rclone_detail::make_child_environment(state);

    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(environment_value(*result, "KASUMI_MASTER_KEY"));
    EXPECT_FALSE(environment_value(*result, "KASUMI_PASSWORD"));
    EXPECT_FALSE(environment_value(*result, "KASUMI_PASSWORD2"));
    EXPECT_FALSE(environment_value(*result, "KASUMI_FUTURE_SECRET"));
    EXPECT_FALSE(environment_value(*result, "RCLONE_DRIVE_TOKEN"));
    EXPECT_EQ(environment_value(*result, "RCLONE_RC_NO_AUTH"), "false");
    EXPECT_EQ(environment_value(*result, "RCLONE_CONFIG"),
              "/tmp/allowed-ambient.conf");
    EXPECT_EQ(environment_value(*result, "RCLONE_RC_PASS"),
              "ephemeral-password");
    EXPECT_EQ(std::ranges::count_if(*result,
                                    [](const auto& entry) {
                                        return entry.first == "RCLONE_RC_PASS";
                                    }),
              1);
}

TEST(RcloneSessionTest, UnicodeConfigPathIsPreservedInChildEnvironment) {
    rclone_detail::State state;
    state.configuration.config_path =
        kasumi::platform::path::from_utf8("高松灯/千早愛音🌸/rclone.conf");

    const auto result = rclone_detail::make_child_environment(state);

    ASSERT_TRUE(result) << kasumi::transport::describe(result.error());
    EXPECT_EQ(
        environment_value(*result, "RCLONE_CONFIG"),
        kasumi::platform::path::to_utf8(*state.configuration.config_path));
}

TEST(RcloneSessionTest, ResolvesExecutableFromUnicodeSearchPath) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-unicode-executable");
    const auto trusted = kasumi::test::workspace_root(workspace) /
                         kasumi::platform::path::from_utf8("高松灯/千早愛音🌸");
#if defined(_WIN32)
    const auto expected = trusted / "rclone.exe";
    auto path = kasumi::test::scoped_windows_environment_variable(
        L"PATH", trusted.native());
#else
    const auto expected = trusted / "rclone";
    auto path = kasumi::test::scoped_environment_variable(
        "PATH", kasumi::platform::path::to_utf8(trusted));
#endif
    kasumi::test::write_text(expected, "trusted executable");
#if !defined(_WIN32)
    std::filesystem::permissions(expected,
                                 std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::add);
#endif
    const kasumi::transport::detail::RcloneConfiguration configuration{
        .remote_name = "remote",
        .remote_root = "root",
        .executable = "rclone",
    };

    const auto resolved =
        rclone_detail::resolve_rclone_executable(configuration);

    ASSERT_TRUE(resolved) << kasumi::transport::describe(resolved.error());
    EXPECT_EQ(*resolved, std::filesystem::canonical(expected));

    struct RestoreDirectory {
        std::filesystem::path path;
        ~RestoreDirectory() {
            std::error_code error;
            std::filesystem::current_path(path, error);
        }
    } restore{std::filesystem::current_path()};
    std::filesystem::current_path(trusted.root_path());
    const auto from_root =
        rclone_detail::resolve_rclone_executable(configuration);
    ASSERT_TRUE(from_root) << kasumi::transport::describe(from_root.error());
    EXPECT_EQ(*from_root, *resolved);
}

TEST(RcloneSessionTest, SkipsExecutableInsideSynchronizedDirectory) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-executable-resolution");
    const auto synchronized =
        kasumi::test::workspace_path(workspace, "synchronized");
    const auto trusted = kasumi::test::workspace_path(workspace, "trusted");
    std::filesystem::create_directories(synchronized);
    std::filesystem::create_directories(trusted);
#if defined(_WIN32)
    constexpr std::string_view executable_name = "rclone.exe";
    constexpr char path_separator = ';';
#else
    constexpr std::string_view executable_name = "rclone";
    constexpr char path_separator = ':';
#endif
    const auto trap = synchronized / executable_name;
    const auto expected = trusted / executable_name;
    kasumi::test::write_text(trap, "trap");
    kasumi::test::write_text(expected, "trusted");
#if !defined(_WIN32)
    std::filesystem::permissions(trap,
                                 std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::add);
    std::filesystem::permissions(expected,
                                 std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::add);
#endif
    const auto search_path =
        synchronized.string() + path_separator + trusted.string();
    auto path = kasumi::test::scoped_environment_variable("PATH", search_path);
    ASSERT_NE(std::getenv("PATH"), nullptr);
    EXPECT_EQ(std::getenv("PATH"), search_path);
    kasumi::transport::detail::RcloneConfiguration configuration{
        .remote_name = "remote",
        .remote_root = "root",
        .executable = "rclone",
        .config_path = std::nullopt,
        .forbidden_executable_root = synchronized,
    };
    auto direct_configuration = configuration;
    direct_configuration.executable = expected;
    const auto direct =
        rclone_detail::resolve_rclone_executable(direct_configuration);
    ASSERT_TRUE(direct.has_value())
        << kasumi::transport::describe(direct.error());

    const auto resolved =
        rclone_detail::resolve_rclone_executable(configuration);

    ASSERT_TRUE(resolved.has_value())
        << kasumi::transport::describe(resolved.error());
    EXPECT_EQ(*resolved, std::filesystem::canonical(expected));
}

struct RcServerState {
    httplib::Server server;
    int port = 0;
    std::thread thread;
    rclone_detail::State client;

    ~RcServerState() {
        server.stop();
        if (thread.joinable()) {
            thread.join();
        }
    }
};

void stop_rc_server(RcServerState& state) {
    state.server.stop();
    if (state.thread.joinable()) {
        state.thread.join();
    }
}

void start_rc_server(RcServerState& state) {
    state.server.Post(
        "/rc/rc/list", [](const httplib::Request&, httplib::Response& r) {
            r.set_content(
                R"({"commands":[{"Path":"operations/fsinfo"},{"Path":"operations/list"},{"Path":"operations/check"},{"Path":"operations/hashsumfile"}]})",
                "application/json");
        });
    state.server.Post(
        "/rc/operations/fsinfo",
        [](const httplib::Request&, httplib::Response& r) {
            r.set_content(
                R"({"Name":"local","Features":{"IsLocal":true},"Hashes":["sha256"]})",
                "application/json");
        });
    state.port = state.server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(state.port, 0);
    state.thread = std::thread([&state] {
        state.server.listen_after_bind();
    });
    state.server.wait_until_ready();
}

void configure_state(rclone_detail::State& state,
                     int port,
                     std::string_view root = "root") {
    state.configuration.remote_name = "test";
    state.configuration.remote_root = std::string{root};
    state.base_url = "/rc";
    state.port = static_cast<std::uint16_t>(port);
    state.ready = true;
}

rclone_detail::State& start_configured_state(RcServerState& remote,
                                             std::string_view root = "root") {
    start_rc_server(remote);
    configure_state(remote.client, remote.port, root);
    return remote.client;
}

void destroy_stack_state(void*) noexcept {
}

kasumi::transport::Transport
make_preflight_transport(rclone_detail::State& state) {
    return kasumi::transport::Transport{
        .state = kasumi::transport::TransportStateHandle{&state,
                                                         destroy_stack_state},
        .storage = rclone_detail::make_storage_operations(),
    };
}

void close_response_early(httplib::Response& response) {
    response.set_content_provider(
        2,
        "application/json",
        [](std::size_t offset, std::size_t, httplib::DataSink& sink) {
            if (offset == 0) {
                sink.write("{", 1);
                return true;
            }
            return false;
        });
}

TEST(RcloneRcClientTest, RetriesClosedConnectionForIdempotentRead) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            if (++calls == 1) {
                close_response_early(response);
                return;
            }
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);

    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{1});
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, "{}");
    EXPECT_EQ(calls, 2);
}

TEST(RcloneRcClientTest, AcceptsVariableReadLatencyWithinEachDeadline) {
    RcServerState remote;
    constexpr std::array delays{
        std::chrono::milliseconds{5},
        std::chrono::milliseconds{90},
        std::chrono::milliseconds{20},
    };
    std::atomic_size_t calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            const auto call = calls.fetch_add(1);
            std::this_thread::sleep_for(delays.at(call));
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);

    for (std::size_t call = 0; call < delays.size(); ++call) {
        const auto result =
            rclone_detail::post_rc_read_only(state,
                                             "operations/list",
                                             "{}",
                                             1024,
                                             std::chrono::milliseconds{250});
        EXPECT_TRUE(result.has_value()) << call;
    }
    stop_rc_server(remote);
    EXPECT_EQ(calls, delays.size());
}

TEST(RcloneRcClientTest, TimeoutDoesNotPoisonFollowingSuccessfulRead) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            if (++calls == 1) {
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
            }
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);

    const auto timed_out = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::milliseconds{20});
    const auto recovered = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::milliseconds{500});
    stop_rc_server(remote);
    ASSERT_FALSE(timed_out.has_value());
    EXPECT_EQ(timed_out.error().code, kasumi::transport::ErrorCode::Timeout);
    EXPECT_TRUE(recovered.has_value());
    EXPECT_EQ(calls, 2);
}

TEST(RcloneRcClientTest, DoesNotRetryTransientFailureForMutation) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/deletefile",
        [&](const httplib::Request&, httplib::Response& response) {
            if (++calls == 1) {
                close_response_early(response);
                return;
            }
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);

    const auto result = rclone_detail::post_rc(
        state, "operations/deletefile", "{}", 1024, std::chrono::seconds{1});
    stop_rc_server(remote);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(calls, 1);
    const auto diagnostic = kasumi::transport::describe(result.error());
    EXPECT_NE(diagnostic.find("io:"), std::string::npos);
    EXPECT_NE(diagnostic.find("endpoint=operations/deletefile"),
              std::string::npos);
    EXPECT_NE(diagnostic.find("duration="), std::string::npos);
    EXPECT_NE(diagnostic.find("RC attempt=1/1"), std::string::npos);
}

TEST(RcloneRcClientTest, ReportsSlowListWithCurrentAttempt) {
    RcServerState remote;
    remote.server.Post(
        "/rc/operations/list",
        [](const httplib::Request&, httplib::Response& response) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1100});
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);
    std::mutex status_mutex;
    std::vector<std::string> statuses;
    state.report_status = [&](std::string_view status) {
        std::lock_guard lock(status_mutex);
        statuses.emplace_back(status);
    };

    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{2});
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value());
    std::lock_guard lock(status_mutex);
    ASSERT_EQ(statuses.size(), 1U);
    EXPECT_NE(statuses.front().find("waiting for remote LIST"),
              std::string::npos);
    EXPECT_NE(statuses.front().find("RC attempt 1/2"), std::string::npos);
    EXPECT_NE(statuses.front().find("endpoint=operations/list"),
              std::string::npos);
}

TEST(RcloneRcClientTest, CancellationStopsPendingReadWithoutRetry) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            std::this_thread::sleep_for(std::chrono::milliseconds{300});
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);
    kasumi::platform::cancellation::reset();
    std::jthread cancel([] {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
        kasumi::platform::cancellation::request();
    });

    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{2});
    stop_rc_server(remote);
    kasumi::platform::cancellation::reset();

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Cancelled);
    EXPECT_EQ(calls, 1);
}

TEST(RcloneRcClientTest, FailsAuthenticationImmediately) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            response.status = 401;
        });
    auto& state = start_configured_state(remote);

    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{1});
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::PermissionDenied);
    EXPECT_EQ(calls, 1);
}

TEST(RcloneRcClientTest, OmitsArbitraryRemoteErrorBodyAndSecrets) {
    RcServerState remote;
    remote.server.Post(
        "/rc-secret/operations/list",
        [](const httplib::Request&, httplib::Response& response) {
            response.status = 500;
            response.set_content(
                R"({"error":"remote-body-marker rc-user-secret rc-password-secret /rc-secret KASUMI_MASTER_KEY=master-secret"})",
                "application/json");
        });
    auto& state = start_configured_state(remote);
    state.username = "rc-user-secret";
    state.password = "rc-password-secret";
    state.base_url = "/rc-secret";
    state.configuration.executable =
        std::filesystem::path{"C:/trusted/rclone.exe"};

    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{1});
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(
        kasumi::transport::mutation_result_is_ambiguous(result.error()));
    EXPECT_EQ(result.error().native_code, 500);
    const auto diagnostic = kasumi::transport::describe(result.error());
    EXPECT_EQ(diagnostic.find("remote-body-marker"), std::string::npos);
    EXPECT_EQ(diagnostic.find("rc-user-secret"), std::string::npos);
    EXPECT_EQ(diagnostic.find("rc-password-secret"), std::string::npos);
    EXPECT_EQ(diagnostic.find("master-secret"), std::string::npos);
    EXPECT_NE(diagnostic.find("C:/trusted/rclone.exe"), std::string::npos);
}

TEST(RcloneRcClientTest, OversizedListFailsWithoutRepeatingTheRequest) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post("/rc/operations/list", [&](const auto&, auto& response) {
        ++calls;
        response.set_chunked_content_provider(
            "application/json",
            [](std::size_t offset, httplib::DataSink& sink) {
                if (offset >= 2048) {
                    sink.done();
                    return true;
                }
                const std::string chunk(512, ' ');
                return sink.write(chunk.data(), chunk.size());
            });
    });
    auto& state = start_configured_state(remote);
    const auto result = rclone_detail::post_rc_read_only(
        state, "operations/list", "{}", 1024, std::chrono::seconds{1});
    stop_rc_server(remote);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
    EXPECT_TRUE(result.error().message.contains("RC response exceeds limit"));
    EXPECT_EQ(calls, 1);
}

TEST(RcloneRcClientTest, CancellationStillAllowsGracefulShutdown) {
    RcServerState remote;
    std::atomic_int quits = 0;
    remote.server.Post("/rc/core/quit", [&](const auto&, auto& response) {
        ++quits;
        response.set_content("{}", "application/json");
    });
    auto& state = start_configured_state(remote);
    kasumi::platform::cancellation::request();
    const auto quit = rclone_detail::request_core_quit_best_effort(state);
    kasumi::platform::cancellation::reset();
    stop_rc_server(remote);
    EXPECT_TRUE(quit);
    EXPECT_EQ(quits, 1);
}

TEST(RcloneStorageTest, OmitsJobBatchRemoteErrorText) {
    const kasumi::transport::ControlReadBatchRequest request{
        .list_prefixes = {"history/writers"},
        .presence_identifiers = {"history/gc/barrier"},
    };
    const auto result = rclone_detail::parse_control_read_batch_response(
        R"({"results":[{"status":500,"error":"remote-secret-marker"},{"item":null}]})",
        request);

    ASSERT_FALSE(result.has_value());
    const auto diagnostic = kasumi::transport::describe(result.error());
    EXPECT_EQ(diagnostic.find("remote-secret-marker"), std::string::npos);
}

TEST(RcloneRcClientTest, NeverTreatsConnectionFailureAsAbsent) {
    RcServerState remote;
    start_rc_server(remote);
    const auto port = remote.port;
    stop_rc_server(remote);
    rclone_detail::State state;
    configure_state(state, port);

    const auto operations = rclone_detail::make_storage_operations();
    const auto result = operations.presence(&state, "history/head");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Io);
}

TEST(RcloneRcClientTest, RejectsInvalidReadResponseWithoutRetry) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            response.set_content("not-json", "application/json");
        });
    auto& state = start_configured_state(remote);

    const auto operations = rclone_detail::make_storage_operations();
    const auto result = operations.list(&state);
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
    EXPECT_EQ(calls, 1);
}

TEST(RcloneStorageTest, PreservesUnicodeLocalPathsInCopyRequests) {
    auto workspace = kasumi::test::make_temp_workspace("rclone-unicode-copy");
    const auto source =
        kasumi::test::workspace_root(workspace) /
        kasumi::platform::path::from_utf8("高松灯/カード💝.png");
    const auto destination =
        kasumi::test::workspace_root(workspace) /
        kasumi::platform::path::from_utf8("千早愛音🌸/𝑬𝒎𝒊𝒍𝒊𝒂-𓆩🌸𓆪.txt");
    kasumi::test::write_text(source, "unicode payload");
    RcServerState remote;
    std::vector<nlohmann::json> requests;
    remote.server.Post(
        "/rc/operations/copyfile",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto request = nlohmann::json::parse(input.body);
            requests.push_back(request);
            if (request.at("srcFs") == "test:root") {
                kasumi::test::write_text(
                    kasumi::platform::path::from_utf8(
                        request.at("dstFs").get<std::string>()) /
                        kasumi::platform::path::from_utf8(
                            request.at("dstRemote").get<std::string>()),
                    "unicode payload");
            }
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);
    const auto operations = rclone_detail::make_storage_operations();

    const auto uploaded = operations.put(&state, source, "object");
    const auto downloaded = operations.get(&state, "object", destination);
    stop_rc_server(remote);

    ASSERT_TRUE(uploaded) << kasumi::transport::describe(uploaded.error());
    ASSERT_TRUE(downloaded) << kasumi::transport::describe(downloaded.error());
    ASSERT_EQ(requests.size(), 2U);
    EXPECT_EQ(requests[0].at("srcFs"),
              kasumi::platform::path::to_utf8(source.parent_path()));
    EXPECT_EQ(requests[0].at("srcRemote"), "カード💝.png");
    EXPECT_EQ(requests[0].at("dstFs"), "test:root");
    EXPECT_EQ(requests[0].at("dstRemote"), "object");
    EXPECT_EQ(requests[0].at("_config").at("NoCheckDest"), true);
    EXPECT_EQ(requests[1].at("srcFs"), "test:root");
    EXPECT_EQ(requests[1].at("srcRemote"), "object");
    EXPECT_EQ(requests[1].at("dstFs"),
              kasumi::platform::path::to_utf8(destination.parent_path()));
    EXPECT_EQ(requests[1].at("dstRemote"), "𝑬𝒎𝒊𝒍𝒊𝒂-𓆩🌸𓆪.txt");
    EXPECT_EQ(requests[1].at("_config").at("IgnoreTimes"), true);
    EXPECT_EQ(kasumi::test::read_text(destination), "unicode payload");
}

TEST(RcloneStorageTest, BoundedDownloadsEnforceSingleAndBatchBudgets) {
    namespace transport = kasumi::transport;
    const auto rclone = transport::probe_rclone_installation();
    if (!rclone.meets_minimum) {
        GTEST_SKIP() << rclone.detail;
    }
    auto workspace = kasumi::test::make_temp_workspace("rclone-bounded-get");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto remote = root / "remote";
    std::filesystem::create_directory(remote);
    const auto config = root / "rclone.conf";
    kasumi::test::write_text(config,
        "[bounded-test]\n"
        "type = alias\n"
        "remote = " + kasumi::platform::path::to_logical_utf8(remote) + "\n");
    auto storage = transport::open_transport(
        "bounded-test:objects", {.rclone_config = config});
    ASSERT_TRUE(storage) << transport::describe(storage.error());
    ASSERT_TRUE(transport::initialize(*storage));
    const auto source = root / "source.bin";
    const std::string bytes(128U * 1024U, 'x');
    kasumi::test::write_text(source, bytes);
    ASSERT_TRUE(transport::put(*storage, source, "bounded/a"));
    ASSERT_TRUE(transport::put(*storage, source, "bounded/b"));

    const auto oversized =
        transport::get_bounded(*storage, "bounded/a", root / "too-large", 1024);
    ASSERT_FALSE(oversized);
    EXPECT_EQ(oversized.error().code, transport::ErrorCode::SizeLimitExceeded)
        << transport::describe(oversized.error());
    EXPECT_FALSE(std::filesystem::exists(root / "too-large"));
    const auto exact =
        transport::get_bounded(*storage, "bounded/a", root / "exact", bytes.size());
    ASSERT_TRUE(exact) << transport::describe(exact.error());
    EXPECT_EQ(kasumi::test::read_text(root / "exact"), bytes);

    ASSERT_TRUE(std::filesystem::create_directory(root / "batch"));
    const auto batch_result = transport::get_batch(
        *storage, {.source_prefix = "bounded",
                   .destination_root = root / "batch",
                   .identifiers = {"a", "b"},
                   .max_bytes = bytes.size()});
    ASSERT_FALSE(batch_result);
    EXPECT_EQ(batch_result.error().code, transport::ErrorCode::SizeLimitExceeded)
        << transport::describe(batch_result.error());
    std::uintmax_t written = 0;
    for (const auto& file : std::filesystem::directory_iterator(root / "batch")) {
        written += file.file_size();
    }
    EXPECT_LE(written, bytes.size());
    ASSERT_TRUE(std::filesystem::create_directory(root / "exact-batch"));
    const auto exact_batch = transport::get_batch(
        *storage, {.source_prefix = "bounded",
                   .destination_root = root / "exact-batch",
                   .identifiers = {"a", "b"},
                   .max_bytes = 2 * bytes.size()});
    ASSERT_TRUE(exact_batch) << transport::describe(exact_batch.error());
}

TEST(RcloneStorageTest, StorageRequestsAreScopedToConfiguredRemoteRoot) {
    struct RecordedRequest {
        std::string endpoint;
        nlohmann::json body;
    };

    RcServerState remote;
    std::vector<RecordedRequest> requests;
    for (const auto endpoint : {"operations/mkdir",
                                "operations/copyfile",
                                "operations/deletefile",
                                "operations/stat",
                                "operations/list"}) {
        remote.server.Post(
            "/rc/" + std::string{endpoint},
            [&, endpoint = std::string{endpoint}](const httplib::Request& input,
                                                  httplib::Response& response) {
                requests.push_back(
                    {endpoint, nlohmann::json::parse(input.body)});
                if (endpoint == "operations/stat") {
                    response.set_content(R"({"item":{"IsDir":false}})",
                                         "application/json");
                } else if (endpoint == "operations/list") {
                    response.set_content(R"({"list":[]})", "application/json");
                } else {
                    response.set_content("{}", "application/json");
                }
                if (endpoint == "operations/copyfile") {
                    const auto request = nlohmann::json::parse(input.body);
                    const auto destination_fs =
                        request.at("dstFs").get<std::string>();
                    if (!destination_fs.starts_with("test:")) {
                        kasumi::test::write_text(
                            kasumi::platform::path::from_utf8(destination_fs) /
                                kasumi::platform::path::from_utf8(
                                    request.at("dstRemote").get<std::string>()),
                            "downloaded payload");
                    }
                }
            });
    }
    auto& state = start_configured_state(remote, "bucket/parent/objects");
    const auto operations = rclone_detail::make_storage_operations();

    auto workspace = kasumi::test::make_temp_workspace("rclone-root-contract");
    const auto source = kasumi::test::workspace_path(workspace, "source.bin");
    const auto destination =
        kasumi::test::workspace_path(workspace, "downloaded/result.bin");
    kasumi::test::write_text(source, "upload payload");

    const auto initialized = operations.initialize(&state);
    const auto uploaded = operations.put(&state, source, "uploads/object");
    const auto downloaded =
        operations.get(&state, "downloads/object", destination);
    const auto removed = operations.remove(&state, "history/archive/remove");
    const auto presence = operations.presence(&state, "history/head");
    const auto listed = operations.list(&state);
    const auto listed_prefix = operations.list_prefix(&state, "history/heads");

    stop_rc_server(remote);

    ASSERT_TRUE(initialized.has_value());
    ASSERT_TRUE(uploaded.has_value());
    ASSERT_TRUE(downloaded.has_value());
    ASSERT_TRUE(removed.has_value());
    EXPECT_EQ(*removed, kasumi::transport::Removal::Removed);
    ASSERT_TRUE(presence.has_value());
    EXPECT_EQ(*presence, kasumi::transport::Presence::Present);
    ASSERT_TRUE(listed.has_value());
    ASSERT_TRUE(listed_prefix.has_value());
    EXPECT_TRUE(listed->empty());
    EXPECT_TRUE(listed_prefix->empty());
    EXPECT_EQ(kasumi::test::read_text(destination), "downloaded payload");

    const auto root = std::string{"test:bucket/parent/objects"};
    const auto source_parent =
        kasumi::platform::path::to_utf8(source.parent_path());
    const auto destination_parent =
        kasumi::platform::path::to_utf8(destination.parent_path());
    const std::vector<RecordedRequest> expected{
        {"operations/mkdir", {{"fs", root}, {"remote", ""}}},
        {"operations/copyfile",
         {{"srcFs", source_parent},
          {"srcRemote", "source.bin"},
          {"dstFs", root},
          {"dstRemote", "uploads/object"},
          {"_config", {{"NoCheckDest", true}}}}},
        {"operations/copyfile",
         {{"srcFs", root},
          {"srcRemote", "downloads/object"},
          {"dstFs", destination_parent},
          {"dstRemote", "result.bin"},
          {"_config", {{"IgnoreTimes", true}}}}},
        {"operations/deletefile",
         {{"fs", root}, {"remote", "history/archive/remove"}}},
        {"operations/stat",
         {{"fs", root},
          {"remote", "history/head"},
          {"opt",
           {{"filesOnly", true}, {"noModTime", true}, {"noMimeType", true}}}}},
        {"operations/list",
         {{"fs", root},
          {"remote", ""},
          {"opt",
           {{"recurse", true},
            {"filesOnly", true},
            {"noModTime", true},
            {"noMimeType", true}}},
          {"_config", {{"FastList", true}}}}},
        {"operations/list",
         {{"fs", root},
          {"remote", "history/heads"},
          {"opt",
           {{"recurse", false},
            {"filesOnly", true},
            {"noModTime", true},
            {"noMimeType", true}}}}},
    };
    ASSERT_EQ(requests.size(), expected.size());
    for (std::size_t index = 0; index < expected.size(); ++index) {
        SCOPED_TRACE(expected[index].endpoint);
        EXPECT_EQ(requests[index].endpoint, expected[index].endpoint);
        EXPECT_EQ(requests[index].body.dump(), expected[index].body.dump());
    }
}

TEST(RcloneStorageTest, DiscoveryIsLazyAndScopedToTheRemoteSession) {
    for (const bool trusted : {true, false}) {
        RcServerState remote;
        int discoveries = 0;
        int hash_calls = 0;
        remote.server.Post(
            "/rc/rc/list", [](const httplib::Request&, httplib::Response& r) {
                r.set_content(
                    R"({"commands":[{"Path":"operations/fsinfo"},{"Path":"config/get"},{"Path":"operations/hashsumfile"}]})",
                    "application/json");
            });
        remote.server.Post(
            "/rc/operations/fsinfo",
            [&](const httplib::Request&, httplib::Response& r) {
                ++discoveries;
                r.set_content(
                    R"({"Name":"test","Features":{},"Hashes":["sha256"]})",
                    "application/json");
            });
        remote.server.Post("/rc/config/get",
                           [&](const httplib::Request&, httplib::Response& r) {
                               r.set_content(trusted ? R"({"type":"drive"})"
                                                     : R"({"type":"ulozto"})",
                                             "application/json");
                           });
        remote.server.Post(
            "/rc/operations/hashsumfile",
            [&](const httplib::Request&, httplib::Response& r) {
                r.set_content(
                    nlohmann::json{
                        {"hashType", "sha256"},
                        {"hash", ++hash_calls == 1 ? "" : std::string(64, 'a')}}
                        .dump(),
                    "application/json");
            });
        auto& state = start_configured_state(remote);
        auto ops = rclone_detail::make_storage_operations();
        EXPECT_EQ(discoveries, 0);
        const auto first = ops.physical_hash(&state, "a", "sha256");
        ASSERT_FALSE(first);
        EXPECT_EQ(first.error().code,
                  kasumi::transport::ErrorCode::Unsupported);
        const auto second = ops.physical_hash(&state, "b", "sha256");
        EXPECT_EQ(second.has_value(), trusted);
        stop_rc_server(remote);
        EXPECT_EQ(discoveries, 1);
        EXPECT_EQ(hash_calls, trusted ? 2 : 0);
    }
}

TEST(RcloneStorageTest, ChangedConfigRetiresWarmCapabilitySession) {
    auto workspace = kasumi::test::make_temp_workspace("rclone-config-changed");
    const auto config = kasumi::test::workspace_path(workspace, "rclone.conf");
    kasumi::test::write_text(config, "[remote]");
    RcServerState remote;
    auto& state = start_configured_state(remote);
    state.configuration.config_path = config;
    auto ops = rclone_detail::make_storage_operations();
    const auto unused = ops.physical_hash(&state, "probe", "unavailable");
    ASSERT_FALSE(unused);
    ASSERT_EQ(unused.error().code, kasumi::transport::ErrorCode::Unsupported);
    auto previous = std::filesystem::last_write_time(config);
    std::filesystem::last_write_time(config,
                                     previous + std::chrono::seconds(5));
    const auto health = ops.health_check(&state);
    ASSERT_FALSE(health);
    EXPECT_EQ(health.error().code,
              kasumi::transport::ErrorCode::BackendUnavailable);
    EXPECT_NE(health.error().message.find("configuration changed"),
              std::string::npos);
}

TEST(RcloneStorageTest, AlternateReferenceChecksPolicyAndOriginalGeneration) {
    using namespace kasumi::crypto::physical;
    RcServerState remote;
    int reads = 0;
    remote.server.Post(
        "/rc/operations/hashsumfile",
        [&](const httplib::Request& req, httplib::Response& r) {
            const auto body = nlohmann::json::parse(req.body);
            const auto copy = kasumi::platform::path::from_utf8(
                                  body.at("fs").get<std::string>()) /
                              "ciphertext";
            EXPECT_EQ(kasumi::test::read_text(copy), "abc");
            ++reads;
            r.set_content(
                R"({"hashType":"md5","hash":"900150983cd24fb0d6963f7d28e17f72"})",
                "application/json");
        });
    auto& state = start_configured_state(remote);
    state.hash_capabilities.emplace();
    state.hash_capabilities->hashes = {"md5"};
    state.hash_capabilities->individual = true;
    const auto storage = rclone_detail::make_storage_operations();
    auto work = kasumi::test::make_temp_workspace("native-reference");
    const auto path = kasumi::test::workspace_path(work, "object");
    kasumi::test::write_text(path, "abc");
    const Digest original{
        Algorithm::Sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        3};
    {
        auto policy = kasumi::test::scoped_environment_variable(
            "KASUMI_UPLOAD_VERIFICATION", "strong");
        auto strong = storage.upload_reference(&state, path, original);
        ASSERT_TRUE(strong);
        EXPECT_EQ(strong->algorithm, Algorithm::Sha256);
    }
    auto policy = kasumi::test::scoped_environment_variable(
        "KASUMI_UPLOAD_VERIFICATION", "transport");
    auto selected = storage.upload_reference(&state, path, original);
    ASSERT_TRUE(selected) << selected.error().message;
    EXPECT_EQ(selected->algorithm, Algorithm::Md5);
    EXPECT_EQ(selected->hex, "900150983cd24fb0d6963f7d28e17f72");
    kasumi::test::write_text(path, "abd");
    EXPECT_FALSE(storage.upload_reference(&state, path, original));
    stop_rc_server(remote);
    EXPECT_EQ(reads, 1);
}

TEST(RcloneStorageTest, MissingHashsumfileMethodIsNotMissingObject) {
    RcServerState remote;
    remote.server.Post(
        "/rc/operations/hashsumfile",
        [](const httplib::Request&, httplib::Response& response) {
            response.status = 404;
            response.set_content(
                R"({"error":"couldn't find method \"operations/hashsumfile\""})",
                "application/json");
        });
    auto& state = start_configured_state(remote);
    const auto operations = rclone_detail::make_storage_operations();

    const auto result =
        operations.physical_hash(&state, "nested/object", "sha256");
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Unsupported);
}

TEST(RcloneStorageTest, UnavailableObjectHashDoesNotDisableOtherQueries) {
    RcServerState remote;
    std::atomic_int calls = 0;
    nlohmann::json request;
    remote.server.Post(
        "/rc/operations/hashsumfile",
        [&](const httplib::Request& input, httplib::Response& response) {
            ++calls;
            request = nlohmann::json::parse(input.body);
            response.status = 500;
            response.set_content(R"({"error":"hash type not supported"})",
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    const auto operations = rclone_detail::make_storage_operations();

    const auto first =
        operations.physical_hash(&state, "nested/object", "sha256");
    const auto calls_after_first = calls.load();
    const auto second =
        operations.physical_hash(&state, "nested/object", "sha256");
    stop_rc_server(remote);

    ASSERT_FALSE(first.has_value());
    EXPECT_EQ(first.error().code, kasumi::transport::ErrorCode::Unsupported);
    ASSERT_FALSE(second.has_value());
    EXPECT_EQ(second.error().code, kasumi::transport::ErrorCode::Unsupported);
    EXPECT_GT(calls_after_first, 0);
    EXPECT_GT(calls.load(), calls_after_first);
    EXPECT_EQ(request.at("fs"), "test:root");
    EXPECT_EQ(request.at("remote"), "nested/object");
}

TEST(RcloneStorageTest, MissingPhysicalHashObjectRemainsObjectNotFound) {
    RcServerState remote;
    remote.server.Post(
        "/rc/operations/hashsumfile",
        [](const httplib::Request&, httplib::Response& response) {
            response.status = 404;
            response.set_content(R"({"error":"object not found"})",
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    const auto operations = rclone_detail::make_storage_operations();

    const auto result =
        operations.physical_hash(&state, "nested/object", "sha256");
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ObjectNotFound);
}

TEST(RcloneStorageTest, MalformedPhysicalHashResponseIsProtocolFailure) {
    const auto valid_hash = std::string(64, 'a');
    const std::vector<std::string> responses{
        R"({"hashType":"SHA-256"})",
        "{\"hash\":\"" + valid_hash + "\",\"hashType\":\"MD5\"}",
        R"({"hash":"not-a-sha256","hashType":"SHA-256"})",
    };
    for (const auto& body : responses) {
        SCOPED_TRACE(body);
        RcServerState remote;
        remote.server.Post(
            "/rc/operations/hashsumfile",
            [&](const httplib::Request&, httplib::Response& response) {
                response.set_content(body, "application/json");
            });
        auto& state = start_configured_state(remote);
        const auto operations = rclone_detail::make_storage_operations();

        const auto result =
            operations.physical_hash(&state, "nested/object", "sha256");
        stop_rc_server(remote);

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::ProtocolFailure);
    }
}

TEST(RcloneStorageTest, AsyncCopyReportsProgressAndStopsCancelledJobs) {
    for (const auto* outcome :
         {"success", "upload", "failure", "missing", "cancel"}) {
        SCOPED_TRACE(outcome);
        const std::string_view mode = outcome;
        const bool upload = mode == "upload";
        const bool success = mode == "success" || upload;
        RcServerState remote;
        std::string group;
        std::atomic_int polls = 0;
        std::atomic_int stops = 0;
        std::atomic_int cleanups = 0;
        const auto start = [&](const httplib::Request& input,
                               httplib::Response& response) {
            const auto body = nlohmann::json::parse(input.body);
            EXPECT_EQ(body.at("_async"), true);
            group = body.at("_group").get<std::string>();
            EXPECT_FALSE(group.empty());
            if (mode == "success") {
                const auto dest = kasumi::platform::path::from_utf8(
                    body.at("dstFs").get<std::string>());
                kasumi::test::write_text(dest / "object", "downloaded data");
            }
            response.set_content(R"({"jobid":7})", "application/json");
        };
        remote.server.Post("/rc/sync/copy", start);
        remote.server.Post("/rc/operations/copyfile", start);
        remote.server.Post(
            "/rc/job/status", [&](const auto& input, auto& response) {
                EXPECT_EQ(nlohmann::json::parse(input.body).at("jobid"), 7);
                const auto poll = ++polls;
                if (success && poll == 1) {
                    response.status = 503;
                    response.set_content(
                        R"({"error":"temporary upstream error"})",
                        "application/json");
                } else if ((success && poll > 2) || stops > 0) {
                    response.set_content(
                        R"({"finished":true,"success":true,"error":""})",
                        "application/json");
                } else if (mode == "failure" || mode == "missing") {
                    response.set_content(
                        nlohmann::json{{"finished", true},
                                       {"success", false},
                                       {"error",
                                        mode == "missing"
                                            ? "object not found"
                                            : "private backend detail"}}
                            .dump(),
                        "application/json");
                } else {
                    response.set_content(R"({"finished":false})",
                                         "application/json");
                }
            });
        remote.server.Post(
            "/rc/core/stats", [&](const auto& input, auto& response) {
                const auto body = nlohmann::json::parse(input.body);
                EXPECT_EQ(body.at("group"), group);
                const bool done = polls > 2;
                const int count = upload ? 2 : 1;
                auto stats = nlohmann::json{{"bytes", done ? 128 : 64},
                                            {"totalBytes", 128},
                                            {"speed", 32},
                                            {"eta", 2},
                                            {"transfers", done ? count : 0},
                                            {"totalTransfers", count}};
                if (upload && !done) {
                    EXPECT_EQ(body.at("short"), false);
                    stats["transferring"] = {
                        {{"name", "other"}, {"bytes", 48}, {"size", 96}},
                        {{"name", "object"}, {"bytes", 16}, {"size", 32}}};
                }
                response.set_content(stats.dump(), "application/json");
            });
        remote.server.Post(
            "/rc/core/stats-delete", [&](const auto& input, auto& response) {
                EXPECT_EQ(nlohmann::json::parse(input.body).at("group"), group);
                ++cleanups;
                response.set_content("{}", "application/json");
            });
        remote.server.Post(
            "/rc/job/stop", [&](const auto& input, auto& response) {
                EXPECT_EQ(nlohmann::json::parse(input.body).at("jobid"), 7);
                ++stops;
                response.set_content("{}", "application/json");
            });
        auto& state = start_configured_state(remote);
        auto workspace =
            kasumi::test::make_temp_workspace("async-copy-progress");
        const auto root = kasumi::test::workspace_root(workspace);
        auto storage = make_preflight_transport(state);
        std::vector<kasumi::transport::TransferProgress> events;
        const auto progress = [&](const auto& event) {
            events.push_back(event);
            if (mode == "cancel") {
                kasumi::platform::cancellation::request();
            }
        };
        kasumi::platform::cancellation::reset();
        const auto result = [&] {
            if (upload) {
                kasumi::test::write_text(root / "object", std::string(32, 'o'));
                kasumi::test::write_text(root / "other", std::string(96, 'x'));
                return kasumi::transport::put_batch(
                    storage,
                    {.source_root = root,
                     .identifiers = {"object", "other"},
                     .on_progress = progress,
                     .progress_identifier = "object"});
            }
            if (mode == "missing") {
                return kasumi::transport::get_with_progress(
                    storage, "object", root / "object", progress);
            }
            return kasumi::transport::get_batch(storage,
                                                {.destination_root = root,
                                                 .identifiers = {"object"},
                                                 .on_progress = progress});
        }();
        kasumi::platform::cancellation::reset();
        stop_rc_server(remote);
        if (success) {
            ASSERT_TRUE(result) << result.error().message;
            ASSERT_EQ(events.size(), 2U);
            EXPECT_EQ(events.front().bytes_transferred, 64U);
            EXPECT_EQ(events.front().eta_seconds, 2U);
            EXPECT_EQ(events.back().bytes_transferred, 128U);
            EXPECT_EQ(events.back().objects_completed, upload ? 2U : 1U);
            if (upload) {
                ASSERT_TRUE(events.front().item);
                EXPECT_EQ(events.front().item->bytes, 16U);
                EXPECT_EQ(events.front().item->total_bytes, 32U);
                EXPECT_FALSE(events.back().item);
            }
        } else {
            using E = kasumi::transport::ErrorCode;
            ASSERT_FALSE(result);
            EXPECT_EQ(result.error().code,
                      mode == "cancel"    ? E::Cancelled
                      : mode == "missing" ? E::ObjectNotFound
                                          : E::BackendUnavailable);
            if (mode == "failure") {
                EXPECT_TRUE(kasumi::transport::mutation_result_is_ambiguous(
                    result.error()));
                EXPECT_TRUE(
                    result.error().message.contains("private backend detail"));
            }
        }
        EXPECT_EQ(stops, mode == "cancel" ? 1 : 0);
        EXPECT_EQ(cleanups, 1);
    }
}

TEST(RcloneStorageTest, DownloadsExactBatchWithOneSequentialCopy) {
    RcServerState remote;
    nlohmann::json request_body;
    std::filesystem::path files_from_path;
    std::string files_from_contents;
    remote.server.Post(
        "/rc/sync/copy",
        [&](const httplib::Request& input, httplib::Response& response) {
            request_body = nlohmann::json::parse(input.body);
            files_from_path =
                kasumi::platform::path::from_utf8(request_body.at("_filter")
                                                      .at("FilesFromRaw")
                                                      .at(0)
                                                      .get<std::string>());
            files_from_contents = kasumi::test::read_text(files_from_path);
            const auto destination = kasumi::platform::path::from_utf8(
                request_body.at("dstFs").get<std::string>());
            kasumi::test::write_text(destination / "a/one", "one");
            kasumi::test::write_text(destination / "b/two", "two");
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);
    auto workspace = kasumi::test::make_temp_workspace("rclone-get-batch");
    const auto destination = kasumi::test::workspace_path(workspace, "batch");
    const auto operations = rclone_detail::make_storage_operations();

    const auto downloaded =
        operations.get_batch(&state,
                             {.source_prefix = "history/commits",
                              .destination_root = destination,
                              .identifiers = {"a/one", "b/two"},
                              .max_parallel_transfers = 1});
    stop_rc_server(remote);
    ASSERT_TRUE(downloaded);
    EXPECT_EQ(request_body.at("srcFs"), "test:root/history/commits");
    EXPECT_EQ(request_body.at("_config").at("Transfers"), 1);
    EXPECT_EQ(request_body.at("_config").at("NoTraverse"), true);
    EXPECT_EQ(request_body.at("_config").at("NoCheckDest"), true);
    EXPECT_EQ(request_body.at("_config").at("NoUpdateModTime"), true);
    EXPECT_FALSE(request_body.at("_filter").contains("IncludeRule"));
    EXPECT_EQ(files_from_contents, "a/one\nb/two\n");
    EXPECT_FALSE(std::filesystem::exists(files_from_path));
}

TEST(RcloneStorageTest, BatchCannotSucceedWithMissingOrStaleDestination) {
    RcServerState remote;
    std::atomic_int individual_requests = 0;
    remote.server.Post(
        "/rc/sync/copy", [](const httplib::Request& request, auto& response) {
            const auto body = nlohmann::json::parse(request.body);
            const auto root = kasumi::platform::path::from_utf8(
                body.at("dstFs").get<std::string>());
            kasumi::test::write_text(root / "present", "fresh");
            response.set_content("{}", "application/json");
        });
    remote.server.Post(
        "/rc/operations/copyfile", [&](const auto&, auto& response) {
            ++individual_requests;
            response.status = 500;
            response.set_content(R"({"error":"object not found"})",
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto workspace =
        kasumi::test::make_temp_workspace("incomplete-rclone-batch");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto operations = rclone_detail::make_storage_operations();
    const auto incomplete = operations.get_batch(
        &state,
        {.destination_root = root, .identifiers = {"present", "missing"}});
    ASSERT_FALSE(incomplete);
    EXPECT_EQ(incomplete.error().code,
              kasumi::transport::ErrorCode::ObjectNotFound);
    EXPECT_EQ(kasumi::test::read_text(root / "present"), "fresh");

    kasumi::test::write_text(root / "missing", "old");
    const auto stale = operations.get_batch(
        &state, {.destination_root = root, .identifiers = {"missing"}});
    stop_rc_server(remote);
    ASSERT_FALSE(stale);
    EXPECT_EQ(stale.error().code, kasumi::transport::ErrorCode::ObjectNotFound);
    EXPECT_EQ(kasumi::test::read_text(root / "missing"), "old");
    EXPECT_EQ(individual_requests, 1);
}

TEST(RcloneStorageTest, UploadsBatchWithoutRedundantDestinationChecks) {
    RcServerState remote;
    std::vector<nlohmann::json> requests;
    remote.server.Post(
        "/rc/sync/copy",
        [&](const httplib::Request& input, httplib::Response& response) {
            requests.push_back(nlohmann::json::parse(input.body));
            response.set_content("{}", "application/json");
        });
    auto& state = start_configured_state(remote);
    auto workspace = kasumi::test::make_temp_workspace("rclone-put-batch");
    const auto source = kasumi::test::workspace_path(workspace, "staged");
    std::filesystem::create_directories(source);
    kasumi::test::write_text(source / "obj1", "ciphertext1");
    kasumi::test::write_text(source / "obj2", "ciphertext2");
    const auto operations = rclone_detail::make_storage_operations();

    const auto uploaded_default = operations.put_batch(
        &state, {.source_root = source, .identifiers = {"obj1", "obj2"}});
    ASSERT_TRUE(uploaded_default);

    const auto uploaded_explicit =
        operations.put_batch(&state,
                             {.source_root = source,
                              .identifiers = {"obj1"},
                              .max_parallel_transfers = 3});
    ASSERT_TRUE(uploaded_explicit);

    stop_rc_server(remote);

    ASSERT_EQ(requests.size(), 2U);

    {
        const auto& req = requests[0];
        EXPECT_EQ(req.at("srcFs"), kasumi::platform::path::to_utf8(source));
        EXPECT_EQ(req.at("dstFs"), "test:root");
        EXPECT_EQ(req.at("createEmptySrcDirs"), false);
        EXPECT_EQ(req.at("_filter").at("IncludeRule"),
                  (nlohmann::json{"/obj1", "/obj2"}));

        const auto& config = req.at("_config");
        EXPECT_EQ(config.at("NoTraverse"), true);
        EXPECT_EQ(config.at("NoUpdateModTime"), true);
        EXPECT_EQ(config.at("NoCheckDest"), true);
        EXPECT_FALSE(config.contains("Transfers"));
        EXPECT_FALSE(config.contains("CheckSum"));
        EXPECT_FALSE(config.contains("IgnoreExisting"));
        EXPECT_FALSE(config.contains("SizeOnly"));
    }

    {
        const auto& req = requests[1];
        EXPECT_EQ(req.at("_filter").at("IncludeRule"),
                  (nlohmann::json{"/obj1"}));
        const auto& config = req.at("_config");
        EXPECT_EQ(config.at("NoTraverse"), true);
        EXPECT_EQ(config.at("NoUpdateModTime"), true);
        EXPECT_EQ(config.at("NoCheckDest"), true);
        EXPECT_EQ(config.at("Transfers"), 3);
        EXPECT_FALSE(config.contains("CheckSum"));
        EXPECT_FALSE(config.contains("IgnoreExisting"));
        EXPECT_FALSE(config.contains("SizeOnly"));
    }
}

TEST(RcloneStorageTest, BatchRejectsGlobMetacharactersAndControlCharacters) {
    RcServerState remote;
    auto& state = start_configured_state(remote);
    auto workspace = kasumi::test::make_temp_workspace("rclone-batch-filter");
    const auto root = kasumi::test::workspace_path(workspace, "root");
    std::filesystem::create_directories(root);
    const auto operations = rclone_detail::make_storage_operations();

    for (const auto* bad : {"obj*", "obj?", "obj[0]", "{a,b}", "obj\nrule"}) {
        const auto put_res = operations.put_batch(
            &state, {.source_root = root, .identifiers = {bad}});
        ASSERT_FALSE(put_res.has_value());
        EXPECT_EQ(put_res.error().code,
                  kasumi::transport::ErrorCode::InvalidIdentifier);

        const auto get_res = operations.get_batch(
            &state, {.destination_root = root, .identifiers = {bad}});
        ASSERT_FALSE(get_res.has_value());
        EXPECT_EQ(get_res.error().code,
                  kasumi::transport::ErrorCode::InvalidIdentifier);
    }

    stop_rc_server(remote);
}

kasumi::transport::PhysicalHashBatchRequest batch_request() {
    return {
        .scratch_root = std::filesystem::path{"scratch"},
        .objects = {{"a", std::string(64, 'a')},
                    {"b", std::string(64, 'b')},
                    {"c", std::string(64, 'c')}},
        .algorithm = "sha256",
    };
}

kasumi::transport::ControlReadBatchRequest control_batch_request() {
    return {.list_prefixes = {"history/writers"},
            .presence_identifiers = {"history/gc/barrier"}};
}

auto parse_control_batch(std::string_view response) {
    return rclone_detail::parse_control_read_batch_response(
        response, control_batch_request());
}

nlohmann::json hash_entry(std::string_view id, char digit) {
    return {{"Path", id},
            {"IsDir", false},
            {"Hashes", {{"sha256", std::string(64, digit)}}}};
}

std::string hash_listing(std::initializer_list<nlohmann::json> entries) {
    return nlohmann::json{{"list", std::vector<nlohmann::json>(entries)}}
        .dump();
}

TEST(RcloneStorageTest, PhysicalHashBatchAcceptsNestedArchiveIdentifier) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-batch-nested-id");
    const std::string source_id(64, 'a');
    const auto archive_id = "history/gc/v1/archive/content/" + source_id;

    RcServerState remote;
    std::atomic_int check_calls = 0;
    nlohmann::json check_request;
    std::string file_list_contents;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request& input, httplib::Response& response) {
            ++check_calls;
            check_request = nlohmann::json::parse(input.body);
            const auto files =
                kasumi::platform::path::from_utf8(check_request.at("_filter")
                                                      .at("FilesFromRaw")
                                                      .at(0)
                                                      .get<std::string>());
            file_list_contents = kasumi::test::read_text(files);
            response.set_content(hash_listing({hash_entry(archive_id, 'b')}),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    const auto request = kasumi::transport::PhysicalHashBatchRequest{
        .scratch_root = kasumi::test::workspace_root(workspace),
        .objects = {{archive_id, std::string(64, 'b')}},
        .algorithm = "sha256",
    };
    const auto result =
        kasumi::transport::physical_hash_batch(transport, request);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << kasumi::transport::describe(result.error());
    EXPECT_EQ(result->matched, (std::vector<std::string>{archive_id}));
    EXPECT_EQ(check_calls.load(), 1);
    EXPECT_EQ(check_request.at("fs"), "test:root");
    EXPECT_EQ(check_request.at("opt").at("showHash"), true);
    EXPECT_EQ(check_request.at("opt").at("hashTypes"),
              nlohmann::json::array({"sha256"}));
    EXPECT_EQ(check_request.at("_config").at("NoTraverse"), true);
    EXPECT_EQ(check_request.at("_config").at("Checkers"), 1);
    EXPECT_EQ(file_list_contents, archive_id + "\n");
    EXPECT_FALSE(std::filesystem::exists(request.scratch_root /
                                         ".kasumi-batch-verify.sha256"));
    EXPECT_FALSE(std::filesystem::exists(request.scratch_root /
                                         ".kasumi-batch-verify.files"));
}

TEST(RcloneStorageTest, PhysicalHashBatchPreservesLiteralNamesInFileList) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-batch-literal-names");
    RcServerState remote;
    std::string names;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto body = nlohmann::json::parse(input.body);
            names = kasumi::test::read_text(
                kasumi::platform::path::from_utf8(body.at("_filter")
                                                      .at("FilesFromRaw")
                                                      .at(0)
                                                      .get<std::string>()));
            response.set_content(hash_listing({hash_entry("#literal [1]", 'b'),
                                               hash_entry("folder/a b", 'a')}),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    const auto result = kasumi::transport::physical_hash_batch(
        transport,
        {.scratch_root = kasumi::test::workspace_root(workspace),
         .objects = {{"folder/a b", std::string(64, 'a')},
                     {"#literal [1]", std::string(64, 'b')}},
         .algorithm = "sha256"});
    stop_rc_server(remote);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(names, "#literal [1]\nfolder/a b\n");
}

TEST(RcloneStorageTest, PhysicalHashBatchPreservesExistingScratchFiles) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            response.set_content(
                hash_listing({hash_entry("one", 'a'), hash_entry("two", 'b')}),
                "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    for (const auto* existing :
         {".kasumi-batch-verify.sha256", ".kasumi-batch-verify.files"}) {
        auto workspace =
            kasumi::test::make_temp_workspace("rclone-batch-existing-file");
        const auto root = kasumi::test::workspace_root(workspace);
        kasumi::test::write_text(root / existing, "keep");
        auto request = batch_request();
        request.scratch_root = root;
        request.objects = {{"one", std::string(64, 'a')},
                           {"two", std::string(64, 'b')}};
        const auto result =
            kasumi::transport::physical_hash_batch(transport, request);
        ASSERT_TRUE(result) << result.error().message;
        EXPECT_EQ(kasumi::test::read_text(root / existing), "keep");
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(root),
                                std::filesystem::directory_iterator{}),
                  1);
    }
    stop_rc_server(remote);
    EXPECT_EQ(calls.load(), 2);
}

TEST(RcloneStorageTest, PhysicalHashBatchCleansScratchFilesAfterRcFailure) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-batch-failed-check");
    const auto root = kasumi::test::workspace_root(workspace);
    RcServerState remote;
    std::atomic_int status = 500;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            response.status = status.load();
            response.set_content(
                status == 404
                    ? R"({"error":"couldn't find method \"operations/list\""})"
                    : "{}",
                "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    auto request = batch_request();
    request.scratch_root = root;
    for (const auto failure : {500, 200, 404}) {
        status = failure;
        const auto result =
            kasumi::transport::physical_hash_batch(transport, request);
        EXPECT_FALSE(result.has_value());
        EXPECT_TRUE(std::filesystem::is_empty(root));
    }
    stop_rc_server(remote);
}

TEST(RcloneStorageTest, PhysicalHashBatchMatchesGenericPathNormalizationEdges) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-batch-path-edges");
    RcServerState remote;
    std::atomic_int check_calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request& input, httplib::Response& response) {
            ++check_calls;
            const auto request = nlohmann::json::parse(input.body);
            auto identifier = kasumi::test::read_text(
                kasumi::platform::path::from_utf8(request.at("_filter")
                                                      .at("FilesFromRaw")
                                                      .at(0)
                                                      .get<std::string>()));
            if (!identifier.empty() && identifier.back() == '\n') {
                identifier.pop_back();
            }
            response.set_content(hash_listing({hash_entry(identifier, 'a')}),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    const auto operations = rclone_detail::make_storage_operations();
    struct PathEdgeCase {
        std::string identifier;
        bool expected;
    };
    const std::array<PathEdgeCase, 5> cases{{
        {"a//b", true},
        {"a/", true},
        {"/a", false},
        {"a/./b", false},
        {"a/../b", false},
    }};

    std::size_t accepted = 0;
    for (const auto& [identifier, expected] : cases) {
        const kasumi::transport::PhysicalHashBatchRequest request{
            .scratch_root = kasumi::test::workspace_root(workspace),
            .objects = {{identifier, std::string(64, 'a')}},
            .algorithm = "sha256",
        };
        const auto through_transport =
            kasumi::transport::physical_hash_batch(transport, request);
        const auto through_backend =
            operations.physical_hash_batch(&state, request);
        EXPECT_EQ(through_transport.has_value(), expected) << identifier;
        EXPECT_EQ(through_backend.has_value(), expected) << identifier;
        if (expected) {
            ++accepted;
            if (through_transport) {
                EXPECT_EQ(through_transport->matched,
                          (std::vector<std::string>{identifier}));
            }
            if (through_backend) {
                EXPECT_EQ(through_backend->matched,
                          (std::vector<std::string>{identifier}));
            }
        } else {
            if (!through_transport) {
                EXPECT_EQ(through_transport.error().code,
                          kasumi::transport::ErrorCode::InvalidIdentifier);
            }
            if (!through_backend) {
                EXPECT_EQ(through_backend.error().code,
                          kasumi::transport::ErrorCode::InvalidIdentifier);
            }
        }
    }

    stop_rc_server(remote);
    EXPECT_EQ(check_calls.load(), static_cast<int>(accepted * 2));
}

TEST(RcloneStorageTest, PhysicalHashBatchRejectsUnsafeIdentifiersBeforeRc) {
    auto workspace =
        kasumi::test::make_temp_workspace("rclone-batch-unsafe-id");
    RcServerState remote;
    std::atomic_int check_calls = 0;
    remote.server.Post(
        "/rc/operations/list",
        [&](const httplib::Request&, httplib::Response& response) {
            ++check_calls;
            response.set_content(
                R"({"differ":[],"error":[],"hashType":"sha256","match":[],"missingOnDst":[],"success":true})",
                "application/json");
        });
    auto& state = start_configured_state(remote);
    auto transport = make_preflight_transport(state);
    const auto operations = rclone_detail::make_storage_operations();
    const std::vector<std::string> unsafe{"",
                                          "/absolute",
                                          R"(\absolute)",
                                          "../escape",
                                          "a/../escape",
                                          "./a",
                                          "a/./b",
                                          R"(a\b)",
                                          R"(C:\escape)",
                                          "a\rb",
                                          "a\nb"};
    for (const auto& identifier : unsafe) {
        const kasumi::transport::PhysicalHashBatchRequest request{
            .scratch_root = kasumi::test::workspace_root(workspace),
            .objects = {{identifier, std::string(64, 'a')}},
            .algorithm = "sha256",
        };
        const auto through_transport =
            kasumi::transport::physical_hash_batch(transport, request);
        EXPECT_FALSE(through_transport.has_value()) << identifier;
        if (!through_transport) {
            EXPECT_EQ(through_transport.error().code,
                      kasumi::transport::ErrorCode::InvalidIdentifier);
        }

        const auto through_backend =
            operations.physical_hash_batch(&state, request);
        EXPECT_FALSE(through_backend.has_value()) << identifier;
        if (!through_backend) {
            EXPECT_EQ(through_backend.error().code,
                      kasumi::transport::ErrorCode::InvalidIdentifier);
        }
    }

    const kasumi::transport::PhysicalHashBatchRequest duplicate{
        .scratch_root = kasumi::test::workspace_root(workspace),
        .objects = {{"archive/a", std::string(64, 'a')},
                    {"archive/a", std::string(64, 'a')}},
        .algorithm = "sha256",
    };
    const auto through_transport =
        kasumi::transport::physical_hash_batch(transport, duplicate);
    EXPECT_FALSE(through_transport.has_value());
    if (!through_transport) {
        EXPECT_EQ(through_transport.error().code,
                  kasumi::transport::ErrorCode::InvalidIdentifier);
    }
    const auto through_backend =
        operations.physical_hash_batch(&state, duplicate);
    EXPECT_FALSE(through_backend.has_value());
    if (!through_backend) {
        EXPECT_EQ(through_backend.error().code,
                  kasumi::transport::ErrorCode::InvalidIdentifier);
    }

    stop_rc_server(remote);
    EXPECT_EQ(check_calls.load(), 0);
}

TEST(RcloneStorageTest, ChecksumListingSeparatesMissingUnavailableAndMismatch) {
    auto request = batch_request();
    request.objects.push_back({"d", std::string(64, 'd')});
    const auto raw =
        hash_listing({hash_entry("a", 'a'),
                      hash_entry("b", '0'),
                      {{"Path", "d"}, {"IsDir", false}, {"Size", 100}}});
    auto parsed =
        rclone_detail::parse_physical_hash_batch_response(raw, request);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->matched, (std::vector<std::string>{"a"}));
    EXPECT_EQ(parsed->mismatched, (std::vector<std::string>{"b"}));
    EXPECT_EQ(parsed->missing, (std::vector<std::string>{"c"}));
    EXPECT_EQ(parsed->unavailable, (std::vector<std::string>{"d"}));
}

TEST(RcloneStorageTest, ChecksumListingRejectsInvalidOrAmbiguousEvidence) {
    const auto a = hash_entry("a", 'a');
    for (const auto& raw : std::vector<std::string>{
             "{",
             "{}",
             R"({"success":true,"match":["a","b","c"]})",
             hash_listing({a, a}),
             hash_listing({hash_entry("unknown", 'b')}),
             hash_listing({{{"Path", "a"},
                            {"IsDir", false},
                            {"Hashes", {{"sha256", "broken"}}}}}),
             hash_listing({{{"Path", "a"},
                            {"IsDir", false},
                            {"Hashes", {{"md5", std::string(32, '1')}}}}}),
             hash_listing({{{"Path", "a"}, {"IsDir", true}}})}) {
        auto result = rclone_detail::parse_physical_hash_batch_response(
            raw, batch_request());
        ASSERT_FALSE(result) << raw;
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::ProtocolFailure);
    }
}

TEST(RcloneStorageTest, LargeChecksumListingMatchesInAnyOrder) {
    auto request = batch_request();
    request.objects.clear();
    auto list = nlohmann::json::array();
    for (std::size_t i = 0; i < 5000; ++i) {
        const auto id = "file_" + std::to_string(i);
        request.objects.push_back({id, std::string(64, 'a')});
        list.push_back(hash_entry(id, 'a'));
    }
    std::ranges::reverse(request.objects);
    auto result = rclone_detail::parse_physical_hash_batch_response(
        nlohmann::json{{"list", list}}.dump(), request);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->matched.size(), request.objects.size());
}

TEST(RcloneStorageTest, ControlBatchParsesPositionalSuccessAndNotFound) {
    const auto result = parse_control_batch(
        R"({"results":[{"list":[{"Path":"history/writers/self"}],"status":200},{"error":"object not found","status":404}]})");
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->listings.size(), 1);
    EXPECT_EQ(result->listings.front(), (std::vector<std::string>{"self"}));
    EXPECT_EQ(result->presences,
              (std::vector<kasumi::transport::Presence>{
                  kasumi::transport::Presence::Absent}));
}

TEST(RcloneStorageTest, ControlReadBatchIsScopedToConfiguredRemoteRoot) {
    RcServerState remote;
    nlohmann::json request_body;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            request_body = nlohmann::json::parse(input.body);
            const auto& list_input = request_body.at("inputs").at(0);
            const auto list_path =
                list_input.at("fs") == "test:bucket/parent/objects"
                    ? "history/writers/self"
                    : "bucket/parent/objects/history/writers/self";
            response.set_content(
                nlohmann::json{
                    {"results",
                     {{{"list", {{{"Path", list_path}}}}, {"status", 200}},
                      {{"item", {{"IsDir", false}}}, {"status", 200}}}}}
                    .dump(),
                "application/json");
        });
    auto& state = start_configured_state(remote, "bucket/parent/objects");
    const auto operations = rclone_detail::make_storage_operations();
    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {"history/writers"},
        .presence_identifiers = {"history/gc/barrier"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << kasumi::transport::describe(result.error());
    ASSERT_EQ(result->listings.size(), 1U);
    EXPECT_EQ(result->listings.front(), (std::vector<std::string>{"self"}));
    EXPECT_EQ(result->presences,
              (std::vector<kasumi::transport::Presence>{
                  kasumi::transport::Presence::Present}));

    const auto root = std::string{"test:bucket/parent/objects"};
    const nlohmann::json expected{{"concurrency", 1},
                                  {"inputs",
                                   {{{"_path", "operations/list"},
                                     {"fs", root},
                                     {"remote", "history/writers"},
                                     {"opt",
                                      {{"recurse", false},
                                       {"filesOnly", true},
                                       {"noModTime", true},
                                       {"noMimeType", true}}}},
                                    {{"_path", "operations/stat"},
                                     {"fs", root},
                                     {"remote", "history/gc/barrier"},
                                     {"opt",
                                      {{"filesOnly", true},
                                       {"noModTime", true},
                                       {"noMimeType", true}}}}}}};
    EXPECT_EQ(request_body.dump(), expected.dump());
}

TEST(RcloneStorageTest, IndependentPresenceBatchUsesConcurrentExecution) {
    RcServerState remote;
    nlohmann::json captured_body;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            captured_body = nlohmann::json::parse(input.body);
            nlohmann::json results = nlohmann::json::array();
            for (std::size_t i = 0; i < captured_body.at("inputs").size();
                 ++i) {
                results.push_back(nlohmann::json{{"item", {{"IsDir", false}}},
                                                 {"status", 200}});
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    kasumi::transport::ControlReadBatchRequest batch;
    batch.presence_identifiers = {
        "content/blob_a", "content/blob_b", "content/blob_c", "content/blob_d"};

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << (result.has_value() ? ""
                               : kasumi::transport::describe(result.error()));
    // Independent presence verification should execute concurrently, not
    // serially
    EXPECT_GT(captured_body.value("concurrency", 1), 1);
    EXPECT_LE(captured_body.value("concurrency", 1), 16);
}

TEST(RcloneStorageTest, IndependentPrefixListBatchUsesConcurrentExecution) {
    RcServerState remote;
    nlohmann::json captured_body;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            captured_body = nlohmann::json::parse(input.body);
            nlohmann::json results = nlohmann::json::array();
            for (const auto& item : captured_body.at("inputs")) {
                const auto prefix = item.at("remote").get<std::string>();
                results.push_back(nlohmann::json{
                    {"list", {{{"Path", prefix + "/item_a"}}}},
                    {"status", 200},
                });
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {"ns/heads", "ns/commits", "ns/gc"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << (result.has_value() ? ""
                               : kasumi::transport::describe(result.error()));
    EXPECT_EQ(captured_body.value("concurrency", 1), 3);
    ASSERT_EQ(captured_body.at("inputs").size(), 3U);
    ASSERT_EQ(result->listings.size(), 3U);
    EXPECT_EQ(result->listings[0], (std::vector<std::string>{"item_a"}));
    EXPECT_EQ(result->listings[1], (std::vector<std::string>{"item_a"}));
    EXPECT_EQ(result->listings[2], (std::vector<std::string>{"item_a"}));
}

TEST(RcloneStorageTest,
     PresenceBatchPositionalResultsUnderConcurrencyWithMixedPresence) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto body = nlohmann::json::parse(input.body);
            nlohmann::json results = nlohmann::json::array();
            // Real rclone v1.75.1 returns results strictly in positional order,
            // without echoing the "input" object for standard operations/stat.
            for (const auto& item : body.at("inputs")) {
                const auto remote_path = item.at("remote").get<std::string>();
                if (remote_path.find("absent") != std::string::npos) {
                    results.push_back(
                        nlohmann::json{{"item", nullptr}, {"status", 200}});
                } else {
                    results.push_back(nlohmann::json{
                        {"item", {{"IsDir", false}}}, {"status", 200}});
                }
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {},
        .presence_identifiers = {"content/present_0",
                                 "content/absent_1",
                                 "content/present_2"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << (result.has_value() ? ""
                               : kasumi::transport::describe(result.error()));
    ASSERT_EQ(result->presences.size(), 3U);
    EXPECT_EQ(result->presences[0], kasumi::transport::Presence::Present);
    EXPECT_EQ(result->presences[1], kasumi::transport::Presence::Absent);
    EXPECT_EQ(result->presences[2], kasumi::transport::Presence::Present);
}

TEST(RcloneStorageTest, PresenceBatchAcceptsRepeatedIdentifiersInSameBatch) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto body = nlohmann::json::parse(input.body);
            nlohmann::json results = nlohmann::json::array();
            for (const auto& item : body.at("inputs")) {
                const auto remote_path = item.at("remote").get<std::string>();
                if (remote_path.find("absent") != std::string::npos) {
                    results.push_back(
                        nlohmann::json{{"item", nullptr}, {"status", 200}});
                } else {
                    results.push_back(nlohmann::json{
                        {"item", {{"IsDir", false}}}, {"status", 200}});
                }
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {},
        .presence_identifiers = {"content/blob_a",
                                 "content/absent_b",
                                 "content/blob_a"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value())
        << (result.has_value() ? ""
                               : kasumi::transport::describe(result.error()));
    ASSERT_EQ(result->presences.size(), 3U);
    EXPECT_EQ(result->presences[0], kasumi::transport::Presence::Present);
    EXPECT_EQ(result->presences[1], kasumi::transport::Presence::Absent);
    EXPECT_EQ(result->presences[2], kasumi::transport::Presence::Present);
}

TEST(RcloneStorageTest, PresenceBatchRejectsMismatchedEchoedInputRemote) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            // Echo input remote swapped: position 0 receives input for blob_b
            nlohmann::json results = nlohmann::json::array({
                {{"input", {{"remote", "content/blob_b"}}},
                 {"item", {{"IsDir", false}}},
                 {"status", 200}},
                {{"input", {{"remote", "content/blob_a"}}},
                 {"item", {{"IsDir", false}}},
                 {"status", 200}},
            });
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {},
        .presence_identifiers = {"content/blob_a", "content/blob_b"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    // Mismatched echoed input at position 0 must be rejected fail-closed
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
}

TEST(RcloneStorageTest, PresenceBatchPartitioningAtExactBoundaryAndAbove) {
    RcServerState remote;
    std::vector<nlohmann::json> captured_requests;
    std::mutex requests_mutex;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto body = nlohmann::json::parse(input.body);
            {
                std::lock_guard lock(requests_mutex);
                captured_requests.push_back(body);
            }
            nlohmann::json results = nlohmann::json::array();
            for (const auto& item_req : body.at("inputs")) {
                if (item_req.value("_path", "") == "operations/list") {
                    results.push_back(nlohmann::json{
                        {"list", nlohmann::json::array()}, {"status", 200}});
                } else {
                    results.push_back(nlohmann::json{
                        {"item", {{"IsDir", false}}}, {"status", 200}});
                }
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    // 1. Exact boundary: 128 items must execute in exactly 1 request
    std::vector<std::string> ids_128;
    ids_128.reserve(128);
    for (int i = 0; i < 128; ++i) {
        ids_128.push_back("content/id_" + std::to_string(i));
    }
    auto result_128 = operations.control_read_batch(
        &state, {.presence_identifiers = ids_128});
    ASSERT_TRUE(result_128.has_value());
    EXPECT_EQ(result_128->presences.size(), 128U);
    {
        std::lock_guard lock(requests_mutex);
        EXPECT_EQ(captured_requests.size(), 1U);
        EXPECT_EQ(captured_requests[0].at("inputs").size(), 128U);
        captured_requests.clear();
    }

    // 2. Just above boundary: 129 items must partition into 2 requests (128 and
    // 1)
    std::vector<std::string> ids_129;
    ids_129.reserve(129);
    for (int i = 0; i < 129; ++i) {
        ids_129.push_back("content/id_" + std::to_string(i));
    }
    auto result_129 = operations.control_read_batch(
        &state, {.presence_identifiers = ids_129});
    ASSERT_TRUE(result_129.has_value());
    EXPECT_EQ(result_129->presences.size(), 129U);
    {
        std::lock_guard lock(requests_mutex);
        EXPECT_EQ(captured_requests.size(), 2U);
        EXPECT_EQ(captured_requests[0].at("inputs").size(), 128U);
        EXPECT_EQ(captured_requests[1].at("inputs").size(), 1U);
        captured_requests.clear();
    }

    // 3. With list_prefixes + >128 presence_identifiers: list runs first,
    // then presence checks are chunked at 128
    std::vector<std::string> ids_130;
    ids_130.reserve(130);
    for (int i = 0; i < 130; ++i) {
        ids_130.push_back("content/id_" + std::to_string(i));
    }
    auto mixed =
        operations.control_read_batch(&state,
                                      {.list_prefixes = {"history/writers"},
                                       .presence_identifiers = ids_130});
    ASSERT_TRUE(mixed.has_value());
    EXPECT_EQ(mixed->listings.size(), 1U);
    EXPECT_EQ(mixed->presences.size(), 130U);
    {
        std::lock_guard lock(requests_mutex);
        ASSERT_EQ(captured_requests.size(), 3U);
        EXPECT_EQ(captured_requests[0].at("inputs").size(), 1U);
        EXPECT_EQ(captured_requests[1].at("inputs").size(), 128U);
        EXPECT_EQ(captured_requests[2].at("inputs").size(), 2U);
    }

    stop_rc_server(remote);
}

TEST(RcloneStorageTest,
     PresenceBatchPartialFailureAfterSuccessfulChunkFailsClosed) {
    RcServerState remote;
    std::atomic<std::size_t> call_count = 0;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& input, httplib::Response& response) {
            const auto ordinal = call_count++;
            if (ordinal == 0) {
                // First chunk (128 items) succeeds
                const auto body = nlohmann::json::parse(input.body);
                nlohmann::json results = nlohmann::json::array();
                for (std::size_t i = 0; i < body.at("inputs").size(); ++i) {
                    results.push_back(nlohmann::json{
                        {"item", {{"IsDir", false}}}, {"status", 200}});
                }
                response.set_content(
                    nlohmann::json{{"results", results}}.dump(),
                    "application/json");
            } else {
                // Second chunk fails with 503
                response.status = 503;
                response.set_content(
                    R"({"error":"backend rate limit exceeded"})",
                    "application/json");
            }
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    // 200 items -> chunks of 128 and 72
    std::vector<std::string> ids_200;
    ids_200.reserve(200);
    for (int i = 0; i < 200; ++i) {
        ids_200.push_back("content/id_" + std::to_string(i));
    }

    const auto result = operations.control_read_batch(
        &state, {.presence_identifiers = ids_200});
    stop_rc_server(remote);

    // Fail-closed invariant: partial success in first chunk must NOT produce
    // partial presence!
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::BackendUnavailable);
}

TEST(RcloneStorageTest,
     PresenceBatchTransportFailureNeverInterpretedAsPresence) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            response.status = 503;
            response.set_content(R"({"error":"temporary service unavailable"})",
                                 "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {},
        .presence_identifiers = {"content/test-blob"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::BackendUnavailable);
}

TEST(RcloneStorageTest, PresenceBatchIncompleteResultsFailClosed) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            response.set_content(
                R"({"results":[{"item":{"IsDir":false},"status":200}]})",
                "application/json");
        });
    auto& state = start_configured_state(remote, "bucket");
    const auto operations = rclone_detail::make_storage_operations();

    const kasumi::transport::ControlReadBatchRequest batch{
        .list_prefixes = {},
        .presence_identifiers = {"content/blob1", "content/blob2"},
    };

    const auto result = operations.control_read_batch(&state, batch);
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
}

TEST(RcloneStorageTest, ControlBatchRejectsMalformedEnvelope) {
    for (const auto response : {"not json",
                                R"({})",
                                R"({"results":{}})",
                                R"({"results":[]})",
                                R"({"results":[{}, {}, {}]})"}) {
        const auto result = parse_control_batch(response);
        ASSERT_FALSE(result.has_value()) << response;
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::ProtocolFailure);
    }
}

TEST(RcloneStorageTest, ControlBatchRejectsFailedStatusWithPlausiblePayload) {
    for (
        const auto response :
        {R"({"results":[{"list":[{"Path":"bench/history/writers/self"}],"status":500},{"item":null,"status":200}]})",
         R"({"results":[{"list":[],"status":200},{"item":null,"status":500}]})"}) {
        const auto result = parse_control_batch(response);
        ASSERT_FALSE(result.has_value()) << response;
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::BackendUnavailable);
        EXPECT_EQ(result.error().native_code, 500);
    }
}

TEST(RcloneStorageTest, ControlBatchRejectsMalformedOrContradictorySubresults) {
    for (
        const auto response :
        {R"({"results":[{"error":7,"status":404},{"item":null,"status":200}]})",
         R"({"results":[{"list":[],"status":"200"},{"item":null,"status":200}]})",
         R"({"results":[{"error":"not found","list":[{"Path":"bench/history/writers/self"}],"status":404},{"item":null,"status":200}]})",
         R"({"results":[{"list":[],"status":200},{"error":"not found","item":{"IsDir":false},"status":404}]})",
         R"({"results":[{"list":7,"status":200},{"item":null,"status":200}]})",
         R"({"results":[{"list":[],"status":200},{"item":7,"status":200}]})",
         R"({"results":[{"list":[],"status":200},{"item":{"IsDir":"false"},"status":200}]})"}) {
        const auto result = parse_control_batch(response);
        ASSERT_FALSE(result.has_value()) << response;
        EXPECT_EQ(result.error().code,
                  kasumi::transport::ErrorCode::ProtocolFailure);
    }
}

// ============================================================================
// Retry and request telemetry tests
// ============================================================================

TEST(RcloneRequestTelemetryTest, RequestPreflightFailureRejectsPathTraversal) {
    rclone_detail::State state;
    state.port = 12345;
    state.base_url = "/rc";
    state.ready = true;

    // Invalid endpoint with path traversal must fail BEFORE HTTP send
    const auto result = rclone_detail::post_rc(
        state, "../forbidden", "{}", 1024, std::chrono::seconds(1));

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);
}

TEST(RcloneStorageTest, RemoveBatchSubmitsBoundedConcurrentJobBatch) {
    RcServerState remote;
    nlohmann::json request;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& req, httplib::Response& response) {
            ++calls;
            request = nlohmann::json::parse(req.body);
            nlohmann::json results = nlohmann::json::array();
            for (const auto& input : request.at("inputs")) {
                results.push_back(nlohmann::json{
                    {"path", "operations/deletefile"},
                    {"input", input},
                    {"status", 200},
                });
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    std::vector<kasumi::transport::RemoveBatchItem> items;
    for (std::size_t index = 0; index < 8; ++index) {
        items.push_back({"candidate-" + std::to_string(index)});
    }
    auto storage = make_preflight_transport(state);

    const auto removed = kasumi::transport::remove_batch(
        storage, {.items = items, .concurrency = 8});
    stop_rc_server(remote);

    ASSERT_TRUE(removed.has_value())
        << kasumi::transport::describe(removed.error());
    ASSERT_EQ(request.size(), 2U);
    ASSERT_EQ(request.at("concurrency"), 8);
    ASSERT_EQ(request.at("inputs").size(), 8U);
    for (std::size_t index = 0; index < items.size(); ++index) {
        const auto& input = request.at("inputs").at(index);
        EXPECT_EQ(input.at("_path"), "operations/deletefile");
        EXPECT_EQ(input.at("fs"), "test:root");
        EXPECT_EQ(input.at("remote"), items[index].identifier);
        EXPECT_EQ(input.size(), 3U);
    }
    ASSERT_EQ(removed->items.size(), 8U);
    for (std::size_t index = 0; index < 8; ++index) {
        EXPECT_EQ(removed->items[index].identifier, items[index].identifier);
        ASSERT_TRUE(removed->items[index].result.has_value());
        EXPECT_EQ(*removed->items[index].result,
                  kasumi::transport::Removal::Removed);
    }
}

TEST(RcloneStorageTest, RemoveBatchCorrelatesOutOfOrderResponses) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& req, httplib::Response& response) {
            auto req_json = nlohmann::json::parse(req.body);
            nlohmann::json results = nlohmann::json::array();
            // Return results in reverse order
            for (auto it = req_json.at("inputs").rbegin();
                 it != req_json.at("inputs").rend();
                 ++it) {
                results.push_back(nlohmann::json{
                    {"path", "operations/deletefile"},
                    {"input", *it},
                    {"status", 200},
                });
            }
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const kasumi::transport::RemoveBatch batch{
        .items = {{"obj-0"}, {"obj-1"}, {"obj-2"}, {"obj-3"}},
        .concurrency = 4,
    };

    const auto result = kasumi::transport::remove_batch(storage, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->items.size(), 4U);
    for (std::size_t i = 0; i < 4; ++i) {
        EXPECT_EQ(result->items[i].identifier, batch.items[i].identifier);
        ASSERT_TRUE(result->items[i].result.has_value());
        EXPECT_EQ(*result->items[i].result,
                  kasumi::transport::Removal::Removed);
    }
}

TEST(RcloneStorageTest, RemoveBatchReportsAlreadyAbsentCorrectly) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& req, httplib::Response& response) {
            auto req_json = nlohmann::json::parse(req.body);
            nlohmann::json results = nlohmann::json::array();
            // First item removed, second item 404 not found
            results.push_back(nlohmann::json{
                {"path", "operations/deletefile"},
                {"input", req_json.at("inputs").at(0)},
                {"status", 200},
            });
            results.push_back(nlohmann::json{
                {"path", "operations/deletefile"},
                {"input", req_json.at("inputs").at(1)},
                {"status", 404},
                {"error", "object not found"},
            });
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const kasumi::transport::RemoveBatch batch{
        .items = {{"present-obj"}, {"absent-obj"}},
        .concurrency = 2,
    };

    const auto result = kasumi::transport::remove_batch(storage, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->items.size(), 2U);
    EXPECT_EQ(result->items[0].identifier, "present-obj");
    ASSERT_TRUE(result->items[0].result.has_value());
    EXPECT_EQ(*result->items[0].result, kasumi::transport::Removal::Removed);

    EXPECT_EQ(result->items[1].identifier, "absent-obj");
    ASSERT_TRUE(result->items[1].result.has_value());
    EXPECT_EQ(*result->items[1].result,
              kasumi::transport::Removal::AlreadyAbsent);
}

TEST(RcloneStorageTest, RemoveBatchRejectsInvalidRequestsBeforeSubmission) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            response.set_content(R"({"results":[{}]})", "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);

    EXPECT_TRUE(kasumi::transport::remove_batch(storage,
                                                {.items = {}, .concurrency = 0})
                    .has_value());
    const std::array<kasumi::transport::RemoveBatch, 7> invalid{
        kasumi::transport::RemoveBatch{.items = {{"../escape"}},
                                       .concurrency = 1},
        kasumi::transport::RemoveBatch{.items = {{"obj-a"}, {"obj-a"}},
                                       .concurrency = 2},
        kasumi::transport::RemoveBatch{.items = {{""}}, .concurrency = 1},
        kasumi::transport::RemoveBatch{.items = {{"path\\backslash"}},
                                       .concurrency = 1},
        kasumi::transport::RemoveBatch{.items = {{"path\rreturn"}},
                                       .concurrency = 1},
        kasumi::transport::RemoveBatch{.items = {{"path\nnewline"}},
                                       .concurrency = 1},
        kasumi::transport::RemoveBatch{.items = {{"valid-obj"}},
                                       .concurrency = 0},
    };
    for (const auto& batch : invalid) {
        const auto result = kasumi::transport::remove_batch(storage, batch);
        ASSERT_FALSE(result.has_value());
        EXPECT_TRUE(result.error().code ==
                        kasumi::transport::ErrorCode::InvalidIdentifier ||
                    result.error().code ==
                        kasumi::transport::ErrorCode::InvalidContext);
    }
    stop_rc_server(remote);
    EXPECT_EQ(calls, 0);
}

TEST(RcloneStorageTest, RemoveBatchRejectsMalformedJobBatchResponses) {
    RcServerState remote;
    const std::vector<std::string> responses{
        "not-json",
        R"({"results":[]})",
        R"({"results":[{},{},{}]})",
        R"({"results":[null,{}]})",
        R"({"results":[{}, {"status":"200"}]})",
        R"({"results":[{}, {"path":"operations/copyfile"}]})",
        R"({"results":[{}, {"input":{"_path":"operations/deletefile","fs":"test:","remote":"root/wrong-id"}}]})",
    };
    std::size_t next_response = 0;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            response.set_content(responses.at(next_response++),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const kasumi::transport::RemoveBatch batch{
        .items = {{"obj-0"}, {"obj-1"}},
        .concurrency = 2,
    };

    for (std::size_t index = 0; index < responses.size(); ++index) {
        const auto result = kasumi::transport::remove_batch(storage, batch);
        ASSERT_FALSE(result.has_value()) << index;
        EXPECT_TRUE(
            kasumi::transport::mutation_result_is_ambiguous(result.error()))
            << index;
    }
    stop_rc_server(remote);
    EXPECT_EQ(next_response, responses.size());
}

TEST(RcloneStorageTest, RemoveBatchMapsMissingJobEndpointToUnsupported) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [](const httplib::Request&, httplib::Response& response) {
            response.status = 404;
            response.set_content(R"({"error":"method not found"})",
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const auto result = kasumi::transport::remove_batch(
        storage, {.items = {{"target-obj"}}, .concurrency = 1});
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Unsupported);
}

TEST(RcloneStorageTest, RemoveBatchDoesNotRetryAmbiguousSubmittedRequest) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request&, httplib::Response& response) {
            ++calls;
            close_response_early(response);
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const auto result = kasumi::transport::remove_batch(
        storage, {.items = {{"target-obj"}}, .concurrency = 1});
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(result.error().code == kasumi::transport::ErrorCode::Io ||
                result.error().code ==
                    kasumi::transport::ErrorCode::ProtocolFailure);
    EXPECT_EQ(calls, 1);
}

TEST(RcloneStorageTest, RemoveBatchReportsPartialFailureAccurately) {
    RcServerState remote;
    remote.server.Post(
        "/rc/job/batch",
        [&](const httplib::Request& req, httplib::Response& response) {
            auto req_json = nlohmann::json::parse(req.body);
            nlohmann::json results = nlohmann::json::array();
            // First item succeeds, second item fails with 500
            results.push_back(nlohmann::json{
                {"path", "operations/deletefile"},
                {"input", req_json.at("inputs").at(0)},
                {"status", 200},
            });
            results.push_back(nlohmann::json{
                {"path", "operations/deletefile"},
                {"input", req_json.at("inputs").at(1)},
                {"status", 500},
                {"error", "backend route not found"},
            });
            response.set_content(nlohmann::json{{"results", results}}.dump(),
                                 "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    const kasumi::transport::RemoveBatch batch{
        .items = {{"success-obj"}, {"failed-obj"}},
        .concurrency = 2,
    };

    const auto result = kasumi::transport::remove_batch(storage, batch);
    stop_rc_server(remote);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->items.size(), 2U);
    EXPECT_EQ(result->items[0].identifier, "success-obj");
    ASSERT_TRUE(result->items[0].result.has_value());
    EXPECT_EQ(*result->items[0].result, kasumi::transport::Removal::Removed);

    EXPECT_EQ(result->items[1].identifier, "failed-obj");
    ASSERT_FALSE(result->items[1].result.has_value());
    EXPECT_EQ(result->items[1].result.error().native_code, 500);
    EXPECT_TRUE(result->items[1].result.error().message.contains(
        "backend route not found"));
    EXPECT_TRUE(kasumi::transport::mutation_result_is_ambiguous(
        result->items[1].result.error()));
}

TEST(RcloneStorageTest, LargeRemovalBatchKeepsEchoedResponsesWithinBudget) {
    RcServerState remote;
    std::atomic_int calls = 0;
    remote.server.Post(
        "/rc/job/batch", [&](const auto& request, auto& response) {
            ++calls;
            const auto body = nlohmann::json::parse(request.body);
            auto results = nlohmann::json::array();
            for (const auto& input : body.at("inputs")) {
                results.push_back({{"path", "operations/deletefile"},
                                   {"input", input},
                                   {"output", nlohmann::json::object()},
                                   {"status", 200}});
            }
            auto encoded =
                nlohmann::json{{"results", std::move(results)}}.dump();
            EXPECT_LT(encoded.size(), 64U * 1024U);
            response.set_content(std::move(encoded), "application/json");
        });
    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);
    kasumi::transport::RemoveBatch batch{.concurrency = 4};
    for (unsigned index = 0; index < 600; ++index) {
        batch.items.push_back(
            {"content/" + std::string(96, 'a') + std::to_string(index)});
    }
    const auto result = kasumi::transport::remove_batch(storage, batch);
    stop_rc_server(remote);
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_GT(calls, 1);
    ASSERT_EQ(result->items.size(), batch.items.size());
    for (std::size_t index = 0; index < result->items.size(); ++index) {
        EXPECT_EQ(result->items[index].identifier,
                  batch.items[index].identifier);
        EXPECT_EQ(result->items[index].result,
                  kasumi::transport::Removal::Removed);
    }
}

TEST(RcloneStorageTest, ConcurrentlyExecutesBatchAndIndividualCopyfileReads) {
    RcServerState remote;
    std::atomic_size_t entered{0};
    std::atomic_size_t active{0};
    std::atomic_size_t peak{0};
    std::atomic_bool release{false};
    std::mutex gate_mutex;
    std::condition_variable gate_cv;

    auto track_and_wait = [&](auto on_release) {
        const auto current = ++active;
        auto prev_peak = peak.load();
        while (current > prev_peak &&
               !peak.compare_exchange_weak(prev_peak, current)) {
        }
        if (++entered == 3) {
            std::lock_guard lock(gate_mutex);
            release = true;
            gate_cv.notify_all();
        } else {
            std::unique_lock lock(gate_mutex);
            gate_cv.wait_for(lock, std::chrono::seconds(10), [&] {
                return release.load();
            });
        }
        on_release();
        --active;
    };

    remote.server.Post(
        "/rc/sync/copy",
        [&](const httplib::Request& request, httplib::Response& response) {
            track_and_wait([&] {
                const auto body = nlohmann::json::parse(request.body);
                const auto destination = kasumi::platform::path::from_utf8(
                    body.at("dstFs").get<std::string>());
                kasumi::test::write_text(destination / "commit-1/cipher-1",
                                         "test-data");
                response.set_content("{}", "application/json");
            });
        });

    remote.server.Post(
        "/rc/operations/copyfile",
        [&](const httplib::Request& req, httplib::Response& response) {
            track_and_wait([&] {
                auto body = nlohmann::json::parse(req.body);
                std::string dst_fs = body.at("dstFs");
                std::string dst_remote = body.at("dstRemote");
                std::filesystem::path dst =
                    kasumi::platform::path::from_utf8(dst_fs) /
                    kasumi::platform::path::from_utf8(dst_remote);
                std::filesystem::create_directories(dst.parent_path());
                std::ofstream out(dst, std::ios::binary);
                out << "test-data";
                out.close();
                response.set_content("{}", "application/json");
            });
        });

    auto& state = start_configured_state(remote);
    auto storage = make_preflight_transport(state);

    std::error_code ec;
    auto temp_dir =
        std::filesystem::temp_directory_path() / "test-rclone-concurrent-reads";
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir / "batch");

    const kasumi::transport::GetBatch batch{
        .source_prefix = "commits",
        .destination_root = temp_dir / "batch",
        .identifiers = {"commit-1/cipher-1"},
    };
    const auto object_dest = temp_dir / "object.dat";
    const auto marker_dest = temp_dir / "marker.dat";

    kasumi::transport::Result batch_res;
    kasumi::transport::Result object_res;
    kasumi::transport::Result marker_res;

    {
        std::jthread t1([&] {
            batch_res = kasumi::transport::get_batch(storage, batch);
        });
        std::jthread t2([&] {
            object_res = kasumi::transport::get(
                storage, "history/objects/0000.dat", object_dest);
        });
        std::jthread t3([&] {
            marker_res = kasumi::transport::get(
                storage, "history/heads/head-1.head", marker_dest);
        });
    }

    stop_rc_server(remote);
    std::filesystem::remove_all(temp_dir, ec);

    EXPECT_EQ(entered, 3U);
    EXPECT_EQ(peak, 3U);
    ASSERT_TRUE(batch_res.has_value())
        << kasumi::transport::describe(batch_res.error());
    ASSERT_TRUE(object_res.has_value())
        << kasumi::transport::describe(object_res.error());
    ASSERT_TRUE(marker_res.has_value())
        << kasumi::transport::describe(marker_res.error());
}

TEST(RcloneSessionTest, RejectsUnsafeRemoteNamesBeforeSpawningProcess) {
    for (const std::string_view bad : {"-leading-dash:root",
                                       ".dotstart:root",
                                       "bad space:root",
                                       "a$b:root"}) {
        const auto opened = kasumi::transport::open_transport(bad);
        ASSERT_FALSE(opened.has_value()) << bad;
        EXPECT_EQ(opened.error().code,
                  kasumi::transport::ErrorCode::InvalidIdentifier)
            << bad;
    }
}

TEST(RcloneSessionTest, ParsesAndValidatesMinimumRcloneVersion) {
    const auto v1 = kasumi::transport::parse_rclone_version(
        "rclone v1.75.1\n- os/version: Microsoft Windows 11");
    ASSERT_TRUE(v1.has_value());
    EXPECT_EQ(v1->major, 1);
    EXPECT_EQ(v1->minor, 75);
    EXPECT_EQ(v1->patch, 1);
    EXPECT_EQ(v1->raw, "v1.75.1");
    EXPECT_TRUE(kasumi::transport::meets_minimum_rclone_version(*v1));

    const auto min_ok = kasumi::transport::parse_rclone_version("v1.60.0");
    ASSERT_TRUE(min_ok.has_value());
    EXPECT_TRUE(kasumi::transport::meets_minimum_rclone_version(*min_ok));

    const auto too_old = kasumi::transport::parse_rclone_version("v1.59.2");
    ASSERT_TRUE(too_old.has_value());
    EXPECT_FALSE(kasumi::transport::meets_minimum_rclone_version(*too_old));

    EXPECT_FALSE(kasumi::transport::parse_rclone_version("").has_value());
    EXPECT_FALSE(
        kasumi::transport::parse_rclone_version("not-a-ver").has_value());
}

TEST(RcloneRcClientTest, RejectsUnsupportedRcloneVersionDuringHandshake) {
    RcServerState remote;
    remote.server.Post("/rc/core/pid", [](const auto&, auto& response) {
        response.set_content(R"({"pid":4242})", "application/json");
    });
    remote.server.Post("/rc/core/version", [](const auto&, auto& response) {
        response.set_content(R"({"version":"v1.59.2","decomposed":[1,59,2]})",
                             "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.ready = false;

    const auto rejected =
        rclone_detail::establish_rc_connection(remote.client, 4242);
    stop_rc_server(remote);

    ASSERT_FALSE(rejected.has_value());
    EXPECT_EQ(rejected.error().code,
              kasumi::transport::ErrorCode::BackendUnavailable);
    EXPECT_NE(rejected.error().message.find("v1.59.2"), std::string::npos);
    EXPECT_NE(rejected.error().message.find("v1.60.0"), std::string::npos);
}

TEST(RcloneRcClientTest, AcceptsSupportedRcloneVersionDuringHandshake) {
    RcServerState remote;
    std::atomic<int> attempts{0};
    remote.server.Post("/rc/core/pid", [&](const auto&, auto& response) {
        if (++attempts == 1) {
            response.status = 503;
            response.set_content(R"({"error":"starting"})", "application/json");
            return;
        }
        response.set_content(R"({"pid":4242})", "application/json");
    });
    remote.server.Post("/rc/core/version", [](const auto&, auto& response) {
        response.set_content(R"({"version":"v1.60.0","decomposed":[1,60,0]})",
                             "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.ready = false;

    const auto accepted =
        rclone_detail::establish_rc_connection(remote.client, 4242);
    stop_rc_server(remote);

    ASSERT_TRUE(accepted.has_value()) << accepted.error().message;
    EXPECT_TRUE(remote.client.ready);
    EXPECT_EQ(attempts.load(), 2);
}

TEST(RcloneSessionTest, ProbeReportsMissingRcloneWhenPathIsEmpty) {
    auto path_guard =
        kasumi::test::scoped_environment_variable("PATH", std::string{});
    const auto probed = kasumi::transport::probe_rclone_installation();
    EXPECT_FALSE(probed.found);
    EXPECT_FALSE(probed.meets_minimum);
    EXPECT_FALSE(probed.detail.empty());
}

TEST(RcloneSessionTest, ParsesListremotesOutputIntoSortedUniqueNames) {
    const auto parsed = kasumi::transport::parse_rclone_listremotes(
        "s3:\r\n  gdrive:  \n\ninvalid_without_colon\ns3:\nbackup-1:\n");
    EXPECT_EQ(parsed, (std::vector<std::string>{"backup-1", "gdrive", "s3"}));
    EXPECT_TRUE(kasumi::transport::parse_rclone_listremotes("").empty());
}

TEST(RcloneSessionTest, ValidatesBandwidthLimitAndTransportOptions) {
    for (const auto* valid :
         {"off", "10M", "500K", "1.5G", "5M:2M", "off:10M", "10M:off"}) {
        EXPECT_TRUE(
            kasumi::transport::validate_bandwidth_limit(valid).has_value())
            << valid;
    }
    for (const auto* invalid :
         {"", "10M:2M:1M", "-5M", "abc", "10Z", "10M\n", "10M 2M"}) {
        EXPECT_FALSE(
            kasumi::transport::validate_bandwidth_limit(invalid).has_value())
            << invalid;
    }

    auto workspace = kasumi::test::make_temp_workspace("transport-opts");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(remote_dir);
    kasumi::transport::TransportOptions invalid_bw{
        .bandwidth_limit = std::string{"not-a-rate"},
    };
    const auto opened = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(remote_dir), invalid_bw);
    EXPECT_FALSE(opened.has_value());
}

TEST(RcloneRcClientTest, CheckRcHealthDetectsHealthyAndStoppedSessions) {
    RcServerState remote;
    remote.server.Post("/rc/core/pid", [](const auto&, auto& response) {
        response.set_content(R"({"pid":4242})", "application/json");
    });
    remote.server.Post("/rc/core/version", [](const auto&, auto& response) {
        response.set_content(R"({"version":"v1.60.0","decomposed":[1,60,0]})",
                             "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.child_pid = 4242;
    remote.client.process_started = true;
    remote.client.ready = false;

    ASSERT_TRUE(rclone_detail::establish_rc_connection(remote.client, 4242)
                    .has_value());
    EXPECT_TRUE(rclone_detail::check_rc_health(remote.client).has_value());

    stop_rc_server(remote);
    EXPECT_FALSE(rclone_detail::check_rc_health(remote.client).has_value());
}

TEST(RcloneRcClientTest, CheckRcHealthRecoversFromStaleKeepAliveConnection) {
    RcServerState remote;
    std::atomic<int> pid_calls{0};
    remote.server.Post("/rc/core/pid", [&](const auto&, auto& response) {
        const int call = pid_calls.fetch_add(1, std::memory_order_relaxed) + 1;
        // Call 1: wait_for_rc_readiness (200)
        // Call 2: check_rc_health initial attempt -> 503 (transient error /
        // dropped connection) Call 3: post_rc_read_only retry -> 200
        if (call == 2) {
            response.status = 503;
            response.set_header("Connection", "close");
            response.set_content(R"({"error":"temporary unavailable"})",
                                 "application/json");
            return;
        }
        response.set_content(R"({"pid":4242})", "application/json");
    });
    remote.server.Post("/rc/core/version", [](const auto&, auto& response) {
        response.set_content(R"({"version":"v1.60.0","decomposed":[1,60,0]})",
                             "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.child_pid = 4242;
    remote.client.process_started = true;
    remote.client.ready = false;

    ASSERT_TRUE(rclone_detail::establish_rc_connection(remote.client, 4242)
                    .has_value());
    const auto health = rclone_detail::check_rc_health(remote.client);
    EXPECT_TRUE(health.has_value()) << (health ? "" : health.error().message);
    EXPECT_TRUE(remote.client.ready);
    EXPECT_GE(pid_calls.load(std::memory_order_relaxed), 3);

    stop_rc_server(remote);
}

TEST(RcloneRcClientTest, CheckRcHealthFailsClosedOnPidMismatchAndStoppedState) {
    RcServerState remote;
    std::atomic<int> reported_pid{4242};
    remote.server.Post("/rc/core/pid", [&](const auto&, auto& response) {
        response.set_content(
            R"({"pid":)" +
                std::to_string(reported_pid.load(std::memory_order_relaxed)) +
                "}",
            "application/json");
    });
    remote.server.Post("/rc/core/version", [](const auto&, auto& response) {
        response.set_content(R"({"version":"v1.60.0","decomposed":[1,60,0]})",
                             "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.child_pid = 4242;
    remote.client.process_started = true;
    remote.client.ready = false;

    ASSERT_TRUE(rclone_detail::establish_rc_connection(remote.client, 4242)
                    .has_value());

    reported_pid.store(9999, std::memory_order_relaxed);
    const auto mismatch = rclone_detail::check_rc_health(remote.client);
    ASSERT_FALSE(mismatch.has_value());
    EXPECT_EQ(mismatch.error().code,
              kasumi::transport::ErrorCode::ProtocolFailure);

    remote.client.process_started = false;
    const auto not_started = rclone_detail::check_rc_health(remote.client);
    ASSERT_FALSE(not_started.has_value());
    EXPECT_EQ(not_started.error().code,
              kasumi::transport::ErrorCode::InvalidContext);

    remote.client.process_started = true;
    remote.client.ready = false;
    const auto not_ready = rclone_detail::check_rc_health(remote.client);
    ASSERT_FALSE(not_ready.has_value());
    EXPECT_EQ(not_ready.error().code,
              kasumi::transport::ErrorCode::InvalidContext);

    stop_rc_server(remote);
}

TEST(RcloneRcClientTest,
     WaitForRcReadinessFailsFastWhenDrainCompletesOrProcessExits) {
    RcServerState remote;
    remote.server.Post("/rc/core/pid", [](const auto&, auto& response) {
        response.status = 503;
        response.set_content(R"({"error":"starting"})", "application/json");
    });
    start_rc_server(remote);
    configure_state(remote.client, remote.port);
    remote.client.child_pid = 4242;
    remote.client.process_started = true;
    remote.client.ready = false;
#if defined(_WIN32)
    remote.client.process_wait_handle = nullptr;
#endif
    std::promise<std::error_code> drain_promise;
    drain_promise.set_value({});
    remote.client.drain_future = drain_promise.get_future();

    const auto started = std::chrono::steady_clock::now();
    const auto result =
        rclone_detail::establish_rc_connection(remote.client, 4242);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    stop_rc_server(remote);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::transport::ErrorCode::ProcessFailure);
    EXPECT_LT(elapsed, std::chrono::seconds{1});
}

TEST(RcloneRcClientTest,
     PostRcReadOnlyRetriesRateLimit429And403AndRejectsAuth403) {
    // 1. HTTP 429 rateLimitExceeded retries with backoff and succeeds on 3rd
    // try.
    {
        RcServerState remote;
        std::atomic<int> calls{0};
        remote.server.Post(
            "/rc/operations/list", [&](const auto&, auto& response) {
                const int attempt =
                    calls.fetch_add(1, std::memory_order_relaxed) + 1;
                if (attempt <= 2) {
                    response.status = 429;
                    response.set_content(
                        R"({"error":"googleapi: Error 429: rateLimitExceeded"})",
                        "application/json");
                    return;
                }
                response.set_content(R"({"list":[]})", "application/json");
            });
        start_rc_server(remote);
        configure_state(remote.client, remote.port);

        const auto res =
            rclone_detail::post_rc_read_only(remote.client,
                                             "operations/list",
                                             "{}",
                                             65536U,
                                             std::chrono::seconds{5});
        stop_rc_server(remote);

        ASSERT_TRUE(res.has_value()) << (res ? "" : res.error().message);
        EXPECT_EQ(calls.load(std::memory_order_relaxed), 3);
    }

    // 2. Persistent HTTP 403 userRateLimitExceeded retries up to 4 times and
    // classifies as BackendUnavailable (not PermissionDenied).
    {
        RcServerState remote;
        std::atomic<int> calls{0};
        remote.server.Post("/rc/operations/list", [&](const auto&, auto& response) {
            calls.fetch_add(1, std::memory_order_relaxed);
            response.status = 403;
            response.set_content(
                R"({"error":"googleapi: Error 403: User Rate Limit Exceeded, userRateLimitExceeded"})",
                "application/json");
        });
        start_rc_server(remote);
        configure_state(remote.client, remote.port);

        const auto res =
            rclone_detail::post_rc_read_only(remote.client,
                                             "operations/list",
                                             "{}",
                                             65536U,
                                             std::chrono::seconds{5});
        stop_rc_server(remote);

        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code,
                  kasumi::transport::ErrorCode::BackendUnavailable);
        EXPECT_EQ(res.error().native_code, 403);
        EXPECT_EQ(calls.load(std::memory_order_relaxed), 4);
    }

    // 3. Genuine HTTP 403 auth rejection fails immediately with
    // PermissionDenied.
    {
        RcServerState remote;
        std::atomic<int> calls{0};
        remote.server.Post(
            "/rc/operations/list", [&](const auto&, auto& response) {
                calls.fetch_add(1, std::memory_order_relaxed);
                response.status = 403;
                response.set_content(R"({"error":"bad rc credentials"})",
                                     "application/json");
            });
        start_rc_server(remote);
        configure_state(remote.client, remote.port);

        const auto res =
            rclone_detail::post_rc_read_only(remote.client,
                                             "operations/list",
                                             "{}",
                                             65536U,
                                             std::chrono::seconds{5});
        stop_rc_server(remote);

        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code,
                  kasumi::transport::ErrorCode::PermissionDenied);
        EXPECT_EQ(res.error().native_code, 403);
        EXPECT_EQ(calls.load(std::memory_order_relaxed), 1);
    }
}

TEST(RcloneStorageTest, AsyncCopyStopsGroupWhenSubmissionResponseIsLost) {
    for (const bool stop_succeeds : {true, false}) {
        SCOPED_TRACE(stop_succeeds);
        RcServerState remote;
        std::string submitted_group;
        std::string stopped_group;
        std::string stats_deleted_group;
        std::atomic_int stop_calls = 0;
        std::atomic_int stats_delete_calls = 0;
        remote.server.Post(
            "/rc/operations/copyfile",
            [&](const httplib::Request& input, httplib::Response& response) {
                const auto body = nlohmann::json::parse(input.body);
                EXPECT_EQ(body.at("_async"), true);
                submitted_group = body.at("_group").get<std::string>();
                response.status = 502;
                response.set_content(R"({"error":"bad gateway after submit"})",
                                     "application/json");
            });
        remote.server.Post(
            "/rc/job/stopgroup",
            [&](const httplib::Request& input, httplib::Response& response) {
                ++stop_calls;
                stopped_group = nlohmann::json::parse(input.body)
                                    .at("group")
                                    .get<std::string>();
                if (stop_succeeds) {
                    response.set_content("{}", "application/json");
                } else {
                    response.status = 500;
                    response.set_content(R"({"error":"stopgroup failed"})",
                                         "application/json");
                }
            });
        remote.server.Post(
            "/rc/core/stats-delete",
            [&](const httplib::Request& input, httplib::Response& response) {
                ++stats_delete_calls;
                stats_deleted_group = nlohmann::json::parse(input.body)
                                          .at("group")
                                          .get<std::string>();
                response.set_content("{}", "application/json");
            });

        auto& state = start_configured_state(remote);
        auto workspace =
            kasumi::test::make_temp_workspace("rclone-async-lost-submit");
        const auto source = kasumi::test::workspace_path(workspace, "object");
        kasumi::test::write_text(source, "payload");
        auto storage = make_preflight_transport(state);

        const auto res = kasumi::transport::put_with_progress(
            storage,
            source,
            "object",
            [](const kasumi::transport::TransferProgress&) {
            });
        stop_rc_server(remote);

        ASSERT_FALSE(res.has_value());
        EXPECT_FALSE(submitted_group.empty());
        EXPECT_EQ(stop_calls.load(), 1);
        EXPECT_EQ(stopped_group, submitted_group);
        if (stop_succeeds) {
            EXPECT_EQ(stats_delete_calls.load(), 1);
            EXPECT_EQ(stats_deleted_group, submitted_group);
            EXPECT_FALSE(res.error().message.contains(
                "rclone async job termination could not be confirmed"));
        } else {
            EXPECT_EQ(stats_delete_calls.load(), 0);
            EXPECT_TRUE(res.error().message.contains(
                "rclone async job termination could not be confirmed"));
        }
    }
}

TEST(RcloneStorageTest, SharedRclonePoolLifecycleOnEmptyPool) {
    auto pool =
        kasumi::transport::create_shared_rclone_pool(std::chrono::seconds{60});
    EXPECT_TRUE(pool.state != nullptr);
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 0U);
    kasumi::transport::evict_idle_rclone_processes(pool);
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 0U);
    kasumi::transport::shutdown_shared_rclone_pool(pool);
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 0U);
    kasumi::transport::shutdown_shared_rclone_pool(pool);
}

TEST(RcloneStorageTest,
     SharedRclonePoolReusesSingleDaemonAcrossProfilesAndEvictsIdle) {
    using namespace std::chrono_literals;
    const auto probe = kasumi::transport::probe_rclone_installation();
    if (!probe.found || !probe.meets_minimum) {
        GTEST_SKIP() << probe.detail;
    }

    auto workspace = kasumi::test::make_temp_workspace("rclone-shared-pool");
    const auto rclone_config =
        kasumi::test::workspace_path(workspace, "rclone.conf");
    kasumi::test::write_text(rclone_config, "[fixture]\ntype = local\n");

    const auto& root = kasumi::test::workspace_root(workspace);
    const auto p1 = kasumi::test::workspace_path(workspace, "p1");
    const auto p2 = kasumi::test::workspace_path(workspace, "p2");
    const auto p3 = kasumi::test::workspace_path(workspace, "p3");
    std::filesystem::create_directories(p1);
    std::filesystem::create_directories(p2);
    std::filesystem::create_directories(p3);

    auto pool = kasumi::transport::create_shared_rclone_pool(200ms);

    auto t1 = kasumi::transport::open_transport(
        "fixture:p1",
        kasumi::transport::TransportOptions{
            .rclone_config = rclone_config,
            .rclone_working_dir = root,
            .shared_rclone_pool = &pool,
        });
    ASSERT_TRUE(t1.has_value()) << t1.error().message;

    auto t2 = kasumi::transport::open_transport(
        "fixture:p2",
        kasumi::transport::TransportOptions{
            .rclone_config = rclone_config,
            .rclone_working_dir = root,
            .shared_rclone_pool = &pool,
        });
    ASSERT_TRUE(t2.has_value()) << t2.error().message;

    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 1U);

    auto* s1 = static_cast<rclone_detail::State*>(t1->state.get());
    auto* s2 = static_cast<rclone_detail::State*>(t2->state.get());
    const auto pid1 =
        rclone_detail::post_rc(*s1, "core/pid", "{}", 64U * 1024U, 5s);
    const auto pid2 =
        rclone_detail::post_rc(*s2, "core/pid", "{}", 64U * 1024U, 5s);
    ASSERT_TRUE(pid1.has_value()) << pid1.error().message;
    ASSERT_TRUE(pid2.has_value()) << pid2.error().message;
    EXPECT_EQ(*pid1, *pid2);

    auto t3 = kasumi::transport::open_transport(
        "fixture:p3",
        kasumi::transport::TransportOptions{
            .rclone_config = rclone_config,
            .bandwidth_limit = std::string{"1M"},
            .rclone_working_dir = root,
            .shared_rclone_pool = &pool,
        });
    ASSERT_TRUE(t3.has_value()) << t3.error().message;
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 2U);

    // Active views prevent eviction even after idle TTL passes.
    std::this_thread::sleep_for(250ms);
    kasumi::transport::evict_idle_rclone_processes(pool);
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 2U);

    // Releasing views allows eviction after idle TTL.
    t1->state.reset();
    t2->state.reset();
    t3->state.reset();
    std::this_thread::sleep_for(250ms);
    kasumi::transport::evict_idle_rclone_processes(pool);
    EXPECT_EQ(kasumi::transport::active_rclone_process_count(pool), 0U);
}

} // namespace
