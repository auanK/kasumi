#include "application/execute.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/observation/state.hpp"
#include "application/profile.hpp"
#include "application/sync/journal.hpp"
#include "core/reconciliation/plan.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/hash_mutation.hpp"
#include "kasumi/test/history_reconciliation.hpp"
#include "kasumi/test/provider_scenarios.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

using kasumi::application::Credentials;
using kasumi::application::ExecutionEnvironment;
using kasumi::application::MasterKeyHex;
using kasumi::application::NoCredentials;
using kasumi::application::Operation;
using kasumi::application::Profile;
using kasumi::application::Request;
using kasumi::application::observation::history::StorageView;

constexpr std::string_view key_hex =
    "7777777777777777777777777777777777777777777777777777777777777777";

using Client =
    std::tuple<std::string, ExecutionEnvironment, std::filesystem::path>;
using Scenario = std::
    tuple<kasumi::test::TempWorkspace, std::filesystem::path, std::uint64_t>;

const std::string& client_name(const Client& client) {
    return std::get<0>(client);
}

const ExecutionEnvironment& client_environment(const Client& client) {
    return std::get<1>(client);
}

const std::filesystem::path& client_local_dir(const Client& client) {
    return std::get<2>(client);
}

void make_directory(const std::filesystem::path& path) {
    std::error_code error;
    if (std::filesystem::create_directories(path, error) || !error) {
        return;
    }
    throw std::filesystem::filesystem_error(
        "could not create E2E directory", path, error);
}

Scenario make_scenario() {
    auto workspace = kasumi::test::make_temp_workspace("e2e-local-sync");
    auto remote = kasumi::test::workspace_path(workspace, "remote");
    make_directory(remote);
    return {std::move(workspace), std::move(remote), 0};
}

Client make_client(Scenario& scenario, std::string name) {
    const auto& workspace = std::get<0>(scenario);
    const auto& remote = std::get<1>(scenario);
    const auto root = kasumi::test::workspace_path(workspace, name);
    const auto app_data = root / "app-data";
    const auto local = root / "local";
    make_directory(app_data);
    make_directory(local);

    Client result{std::move(name), ExecutionEnvironment{app_data}, local};
    auto created = kasumi::application::create_profile(
        client_environment(result),
        Profile{.name = client_name(result),
                .local_dir = client_local_dir(result),
                .remote_dir = kasumi::platform::path::to_utf8(remote)},
        MasterKeyHex{std::string{key_hex}});
    if (!created) {
        throw std::runtime_error("could not create E2E profile: " +
                                 created.error().detail);
    }
    return result;
}

Client make_client_at_root_length(Scenario& scenario,
                                  std::string name,
                                  std::size_t root_length) {
    const auto& workspace = std::get<0>(scenario);
    const auto& remote = std::get<1>(scenario);
    const auto base = kasumi::test::workspace_root(workspace);
    const auto base_length = base.native().size();
    const auto prefix = name + "-";
    const auto min_length = base_length + 1 + prefix.size();
    const auto filler_length =
        min_length < root_length ? root_length - min_length : 1;
    const auto root = base / (prefix + std::string(filler_length, 'r'));
    const auto app_data = root / "appdata" / "kasumi";
    const auto local = root / "local";
    make_directory(app_data);
    make_directory(local);

    Client result{std::move(name), ExecutionEnvironment{app_data}, local};
    const auto created = kasumi::application::create_profile(
        client_environment(result),
        Profile{.name = client_name(result),
                .local_dir = client_local_dir(result),
                .remote_dir = kasumi::platform::path::to_utf8(remote)},
        MasterKeyHex{std::string{key_hex}});
    if (!created) {
        throw std::runtime_error("could not create E2E profile: " +
                                 created.error().detail);
    }
    return result;
}

kasumi::test::scenarios::TwoClientSyncScenario
shared_scenario(Scenario& scenario,
                const Client& a,
                const Client& b,
                std::string_view name) {
    return {
        .remote_locator =
            kasumi::platform::path::to_utf8(std::get<1>(scenario)),
        .scratch_root = kasumi::test::workspace_path(
            std::get<0>(scenario), "shared-scenarios/" + std::string{name}),
        .a = {.profile = client_name(a),
              .local_root = client_local_dir(a),
              .environment = client_environment(a)},
        .b = {.profile = client_name(b),
              .local_root = client_local_dir(b),
              .environment = client_environment(b)},
    };
}

std::expected<kasumi::application::SyncCompleted, std::string>
execute_sync_completed(const Client& client) {
    auto report = kasumi::application::execute(
        {Request{Operation::Sync, client_name(client)},
         Credentials{NoCredentials{}},
         client_environment(client)});
    if (!report) {
        return std::unexpected(report.error().detail);
    }
    const auto* summary =
        std::get_if<kasumi::application::SyncCompleted>(&report->data);
    if (summary == nullptr) {
        return std::unexpected("unexpected application response payload");
    }
    return *summary;
}

std::expected<void, std::string> sync(const Client& client,
                                      bool allow_empty_local = false) {
    return kasumi::test::scenarios::sync(
        client_environment(client), client_name(client), allow_empty_local);
}

testing::AssertionResult sync_succeeds(const Client& client,
                                       bool allow_empty_local = false) {
    const auto result = sync(client, allow_empty_local);
    if (!result) {
        return testing::AssertionFailure()
               << client_name(client) << ": " << result.error();
    }
    return testing::AssertionSuccess();
}

std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> decode_key() {
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> result{};
    result.fill(0x77U);
    return result;
}

std::expected<StorageView, std::string> remote(Scenario& scenario) {
    const auto& remote_path = std::get<1>(scenario);
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(remote_path));
    if (!storage) {
        return std::unexpected(storage.error().message);
    }
    const auto observer = kasumi::test::workspace_path(
        std::get<0>(scenario),
        "observations/" + std::to_string(std::get<2>(scenario)++));
    make_directory(observer);
    auto observed = kasumi::application::observation::history::observe(
        *storage, decode_key(), observer, false);
    if (!observed) {
        return std::unexpected(observed.error().detail);
    }
    return std::move(*observed);
}

std::expected<std::vector<std::string>, std::string>
remote_identifiers(Scenario& scenario) {
    const auto& remote_path = std::get<1>(scenario);
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(remote_path));
    if (!storage) {
        return std::unexpected(storage.error().message);
    }
    auto identifiers = kasumi::transport::list(*storage);
    if (!identifiers) {
        return std::unexpected(identifiers.error().message);
    }
    std::ranges::sort(*identifiers);
    return std::move(*identifiers);
}

std::expected<std::optional<kasumi::state_storage::StoredState>, std::string>
state(const Client& client) {
    auto runtime =
        kasumi::runtime::resolve(client_environment(client).app_data_dir,
                                 client_name(client),
                                 kasumi::runtime::AccessMode::ReadOnly);
    if (!runtime) {
        return std::unexpected(runtime.error().detail);
    }
    return kasumi::state_storage::load_state(runtime->database_path);
}

void expect_converged(Scenario& scenario,
                      std::initializer_list<const Client*> clients) {
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << (observed ? "" : observed.error());
    ASSERT_EQ(observed->logical_heads.size(), 1U);

    for (const auto* client : clients) {
        auto stored = state(*client);
        ASSERT_TRUE(stored.has_value()) << stored.error();
        ASSERT_TRUE(stored->has_value());
        EXPECT_EQ((*stored)->commit_id, observed->logical_heads.front());
        EXPECT_EQ((*stored)->tree, observed->effective_tree);
    }
}

void expect_fixed_point(Scenario& scenario, const Client& client) {
    const auto before_files =
        kasumi::test::snapshot_tree(client_local_dir(client));
    auto before_state = state(client);
    ASSERT_TRUE(before_state.has_value()) << before_state.error();
    ASSERT_TRUE(before_state->has_value());
    auto before_remote = remote(scenario);
    ASSERT_TRUE(before_remote.has_value()) << before_remote.error();
    auto before_identifiers = remote_identifiers(scenario);
    ASSERT_TRUE(before_identifiers.has_value()) << before_identifiers.error();

    auto synchronized = sync(client);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();

    EXPECT_EQ(kasumi::test::snapshot_tree(client_local_dir(client)),
              before_files);
    auto after_state = state(client);
    ASSERT_TRUE(after_state.has_value()) << after_state.error();
    ASSERT_TRUE(after_state->has_value());
    EXPECT_EQ((*after_state)->commit_id, (*before_state)->commit_id);
    EXPECT_EQ((*after_state)->tree, (*before_state)->tree);

    auto after_remote = remote(scenario);
    ASSERT_TRUE(after_remote.has_value()) << after_remote.error();
    EXPECT_EQ(after_remote->logical_heads, before_remote->logical_heads);
    EXPECT_EQ(after_remote->effective_tree, before_remote->effective_tree);

    auto after_identifiers = remote_identifiers(scenario);
    ASSERT_TRUE(after_identifiers.has_value()) << after_identifiers.error();
    EXPECT_EQ(*after_identifiers, *before_identifiers);

    for (const auto operation : {Operation::Status, Operation::Preview}) {
        auto report = kasumi::application::execute(
            {Request{operation, client_name(client)},
             Credentials{NoCredentials{}},
             client_environment(client)});
        ASSERT_TRUE(report.has_value()) << report.error().detail;
        ASSERT_EQ(report->operation, operation);
        const auto* plan =
            std::get_if<kasumi::application::PlanReport>(&report->data);
        ASSERT_NE(plan, nullptr);
        EXPECT_TRUE(plan->items.empty());
        EXPECT_TRUE(
            std::ranges::all_of(plan->action_counts, [](std::uint32_t count) {
                return count == 0;
            }));
        EXPECT_EQ(plan->upload_bytes, 0U);
        EXPECT_EQ(plan->download_bytes, 0U);
        EXPECT_FALSE(plan->has_conflicts);
    }
}

void set_mtime(const Client& client,
               std::string_view path,
               std::filesystem::file_time_type timestamp) {
    const auto target =
        client_local_dir(client) / kasumi::platform::path::from_utf8(path);
    const auto result =
        kasumi::platform::metadata::set_last_write_time(target, timestamp);
    ASSERT_TRUE(result.has_value()) << result.error();
}

void remove_file(const Client& client, std::string_view path) {
    std::error_code error;
    ASSERT_TRUE(std::filesystem::remove(
        client_local_dir(client) / kasumi::platform::path::from_utf8(path),
        error));
    ASSERT_FALSE(error) << error.message();
}

void remove_directory(const Client& client, std::string_view path) {
    std::error_code error;
    ASSERT_TRUE(std::filesystem::remove(
        client_local_dir(client) / kasumi::platform::path::from_utf8(path),
        error));
    ASSERT_FALSE(error) << error.message();
}

void expect_file(const Client& client,
                 std::string_view path,
                 std::string_view contents) {
    const auto file =
        client_local_dir(client) / kasumi::platform::path::from_utf8(path);
    ASSERT_TRUE(std::filesystem::is_regular_file(file));
    EXPECT_EQ(kasumi::test::read_text(file), contents);
}

void write_deterministic_payload(const std::filesystem::path& path,
                                 unsigned version) {
    constexpr std::size_t payload_size = 100U * 1024U * 1024U;
    constexpr std::size_t block_size = 1024U * 1024U;
    std::vector<char> block(block_size);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(output.is_open());
    for (std::size_t offset = 0; offset < payload_size; offset += block_size) {
        for (std::size_t index = 0; index < block_size; ++index) {
            block[index] = static_cast<char>(
                (index + offset + static_cast<std::size_t>(version) * 31U) %
                251U);
        }
        output.write(block.data(), static_cast<std::streamsize>(block.size()));
        ASSERT_TRUE(output.good());
    }
    output.close();
    ASSERT_TRUE(output.good());
}

void expect_absent(const Client& client, std::string_view path) {
    EXPECT_FALSE(std::filesystem::exists(
        client_local_dir(client) / kasumi::platform::path::from_utf8(path)));
}

void expect_remote_present(const StorageView& remote, std::string_view path) {
    EXPECT_NE(kasumi::find_row(remote.effective_tree, path), nullptr);
}

void expect_remote_absent(const StorageView& remote, std::string_view path) {
    EXPECT_EQ(kasumi::find_row(remote.effective_tree, path), nullptr);
}

void seed_remote_ignore_vault(Scenario& scenario, const Client& seed) {
    kasumi::test::write_text(client_local_dir(seed) / ".kasumiignore",
                             "/Screenshots/\n");
    kasumi::test::write_text(client_local_dir(seed) / "Alpha.jpg", "alpha");
    kasumi::test::write_text(client_local_dir(seed) / "Zulu.jpg", "zulu");
    ASSERT_TRUE(sync_succeeds(seed));
    expect_file(seed, ".kasumiignore", "/Screenshots/\n");

    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    ASSERT_FALSE(observed->logical_heads.empty());
    expect_remote_present(*observed, ".kasumiignore");
    expect_remote_present(*observed, "Alpha.jpg");
    expect_remote_present(*observed, "Zulu.jpg");
    expect_remote_absent(*observed, "Screenshots");
}

void exercise_managed_to_ignored_residual(bool rename_remote_file) {
    auto scenario = make_scenario();
    const auto a = make_client(scenario, "a");
    const auto b = make_client(scenario, "b");
    constexpr std::string_view main_contents = "managed main file";
    constexpr std::string_view backup_contents = "original backup bytes";

    kasumi::test::write_text(client_local_dir(a) / "Projetos/main.cpp",
                             main_contents);
    kasumi::test::write_text(client_local_dir(a) / "Projetos/arquivo.bak",
                             backup_contents);
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    auto initially_managed = remote(scenario);
    ASSERT_TRUE(initially_managed.has_value()) << initially_managed.error();
    expect_remote_present(*initially_managed, "Projetos/main.cpp");
    expect_remote_present(*initially_managed, "Projetos/arquivo.bak");
    expect_file(b, "Projetos/arquivo.bak", backup_contents);

    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore", "*.bak\n");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_file(a, "Projetos/arquivo.bak", backup_contents);
    expect_file(b, "Projetos/arquivo.bak", backup_contents);

    auto accepted_ignore = remote(scenario);
    ASSERT_TRUE(accepted_ignore.has_value()) << accepted_ignore.error();
    expect_remote_present(*accepted_ignore, "Projetos/main.cpp");
    expect_remote_absent(*accepted_ignore, "Projetos/arquivo.bak");

    // This is a filesystem-only cleanup on B; the ignore rule keeps it out of
    // the synchronized logical tree.
    remove_file(b, "Projetos/arquivo.bak");
    if (rename_remote_file) {
        std::error_code error;
        std::filesystem::create_directories(client_local_dir(b) / "Projects",
                                            error);
        ASSERT_FALSE(error) << error.message();
        std::filesystem::rename(client_local_dir(b) / "Projetos/main.cpp",
                                client_local_dir(b) / "Projects/main.cpp",
                                error);
        ASSERT_FALSE(error) << error.message();
        remove_directory(b, "Projetos");
    } else {
        remove_file(b, "Projetos/main.cpp");
        remove_directory(b, "Projetos");
    }
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));

    expect_file(a, "Projetos/arquivo.bak", backup_contents);
    EXPECT_TRUE(
        std::filesystem::is_directory(client_local_dir(a) / "Projetos"));
    expect_absent(a, "Projetos/main.cpp");
    auto accepted = state(a);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    ASSERT_TRUE(accepted->has_value());
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "Projetos"), nullptr);
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "Projetos/arquivo.bak"),
              nullptr);

    auto final_remote = remote(scenario);
    ASSERT_TRUE(final_remote.has_value()) << final_remote.error();
    expect_remote_absent(*final_remote, "Projetos");
    expect_remote_absent(*final_remote, "Projetos/main.cpp");
    expect_remote_absent(*final_remote, "Projetos/arquivo.bak");
    if (rename_remote_file) {
        expect_file(a, "Projects/main.cpp", main_contents);
        expect_remote_present(*final_remote, "Projects/main.cpp");
    } else {
        expect_absent(a, "Projects/main.cpp");
        expect_remote_absent(*final_remote, "Projects/main.cpp");
    }
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
    expect_fixed_point(scenario, b);
}

std::pair<Client, Client> make_client_pair(Scenario& scenario,
                                           std::string first_name = "a",
                                           std::string second_name = "b") {
    return {make_client(scenario, std::move(first_name)),
            make_client(scenario, std::move(second_name))};
}

void expect_converged_pair(Scenario& scenario,
                           const Client& first,
                           const Client& second) {
    expect_converged(scenario, {&first, &second});
    expect_fixed_point(scenario, first);
    expect_fixed_point(scenario, second);
}

[[nodiscard]] ::testing::AssertionResult
sync_pair_succeeds(const Client& first, const Client& second) {
    if (const auto r1 = sync_succeeds(first); !r1) {
        return r1;
    }
    return sync_succeeds(second);
}

void expect_no_transaction_artifacts(
    const kasumi::runtime::RuntimeData& runtime) {
    const auto profile = runtime.database_path.parent_path();
    EXPECT_FALSE(std::filesystem::exists(
        profile / kasumi::application::sync::journal::journal_file_name));
    EXPECT_FALSE(std::filesystem::exists(
        profile /
        (std::string{kasumi::application::sync::journal::journal_file_name} +
         std::string{kasumi::application::sync::journal::temporary_suffix})));
    const auto transactions = profile / ".transactions";
    if (std::filesystem::exists(transactions)) {
        EXPECT_TRUE(std::filesystem::is_empty(transactions));
    }
}

TEST(H3LocalSyncTest, OfflineCrissCrossReconcilesThroughRealSync) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario, "offline", "left");
    const auto c = make_client(scenario, "right");
    const std::array clients{
        kasumi::test::scenarios::SyncScenarioClient{
            client_name(a), client_local_dir(a), client_environment(a)},
        kasumi::test::scenarios::SyncScenarioClient{
            client_name(b), client_local_dir(b), client_environment(b)},
        kasumi::test::scenarios::SyncScenarioClient{
            client_name(c), client_local_dir(c), client_environment(c)}};
    kasumi::test::scenarios::ReconciliationEvidence evidence;
    const auto root = std::get<1>(scenario);
    const auto verify_owner = [&] {
        if (root.parent_path() !=
                kasumi::test::workspace_root(std::get<0>(scenario)) ||
            !std::filesystem::is_directory(root)) {
            throw std::runtime_error("local scenario ownership changed");
        }
    };
    ASSERT_NO_THROW(kasumi::test::scenarios::reconcile_offline_criss_cross(
        kasumi::platform::path::to_utf8(root),
        root.parent_path() / "scratch",
        clients,
        decode_key(),
        2026102917U,
        verify_owner,
        evidence));
    EXPECT_TRUE(evidence.topology_confirmed);
    EXPECT_TRUE(evidence.converged);
    EXPECT_TRUE(evidence.fsck_pass);
    EXPECT_EQ(evidence.no_op_calls, 3U);
    expect_converged(scenario, {&a, &b, &c});
}

TEST(H3LocalSyncTest, BootstrapAndNestedTreeConverge) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    const auto unicode_dir = kasumi::platform::path::from_utf8("pasta-日本");
    const auto unicode_file =
        kasumi::platform::path::from_utf8("usuário-☁.txt");
    const auto a_unicode = client_local_dir(a) / unicode_dir / unicode_file;
    const std::string expected_dir_utf8 = "pasta-日本";
    const std::string expected_file_utf8 = "pasta-日本/usuário-☁.txt";

    const std::vector<kasumi::test::scenarios::SeedFile> seed_files{
        {"alpha.txt", "alpha"},
        {"beta.txt", "beta"},
        {"docs/readme.txt", "readme"},
        {"docs/nested/data.txt", "data"},
        {"images/image.bin", "binary"},
        {"pasta-日本/usuário-☁.txt", "unicode-v1"},
    };
    const auto published = kasumi::test::scenarios::publish_seed_files(
        client_environment(a), client_name(a), client_local_dir(a), seed_files);
    ASSERT_TRUE(published.has_value()) << published.error();
    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    expect_remote_present(*observed_remote, "alpha.txt");
    expect_remote_present(*observed_remote, "docs/nested/data.txt");
    expect_remote_present(*observed_remote, expected_dir_utf8);
    expect_remote_present(*observed_remote, expected_file_utf8);

    const auto* r_dir =
        kasumi::find_row(observed_remote->effective_tree, expected_dir_utf8);
    ASSERT_NE(r_dir, nullptr);
    EXPECT_TRUE(r_dir->is_directory);
    const auto* r_file =
        kasumi::find_row(observed_remote->effective_tree, expected_file_utf8);
    ASSERT_NE(r_file, nullptr);
    EXPECT_FALSE(r_file->is_directory);
    EXPECT_EQ(r_file->path, expected_file_utf8);

    const auto materialized = kasumi::test::scenarios::materialize_files(
        client_environment(b), client_name(b), client_local_dir(b), seed_files);
    ASSERT_TRUE(materialized.has_value()) << materialized.error();
    expect_file(b, "alpha.txt", "alpha");
    expect_file(b, "docs/readme.txt", "readme");
    expect_file(b, "docs/nested/data.txt", "data");
    expect_file(b, "images/image.bin", "binary");

    const auto b_unicode = client_local_dir(b) / unicode_dir / unicode_file;
    ASSERT_TRUE(std::filesystem::is_regular_file(b_unicode));
    EXPECT_EQ(kasumi::test::read_text(b_unicode), "unicode-v1");

    // Re-scan client B to confirm: remote logical UTF-8 -> native path ->
    // scanner -> logical UTF-8
    const auto b_scan = kasumi::application::observation::scanner::scan_result(
        client_local_dir(b));
    ASSERT_TRUE(b_scan.has_value())
        << kasumi::application::observation::scanner::describe(b_scan.error());
    const auto* b_scan_dir =
        kasumi::find_row(b_scan->snapshot, expected_dir_utf8);
    ASSERT_NE(b_scan_dir, nullptr);
    EXPECT_TRUE(b_scan_dir->is_directory);
    const auto* b_scan_file =
        kasumi::find_row(b_scan->snapshot, expected_file_utf8);
    ASSERT_NE(b_scan_file, nullptr);
    EXPECT_FALSE(b_scan_file->is_directory);
    EXPECT_EQ(b_scan_file->path, expected_file_utf8);
    EXPECT_EQ(b_scan_file->size, 10U);

    // Reverse path B -> A: modify on B and sync to A
    kasumi::test::write_text(b_unicode, "unicode-v2");

    ASSERT_TRUE(sync_pair_succeeds(b, a));

    ASSERT_TRUE(std::filesystem::is_regular_file(a_unicode));
    EXPECT_EQ(kasumi::test::read_text(a_unicode), "unicode-v2");

    auto remote_after_v2 = remote(scenario);
    ASSERT_TRUE(remote_after_v2.has_value()) << remote_after_v2.error();
    expect_remote_present(*remote_after_v2, expected_dir_utf8);
    expect_remote_present(*remote_after_v2, expected_file_utf8);
    const auto* v2_file =
        kasumi::find_row(remote_after_v2->effective_tree, expected_file_utf8);
    ASSERT_NE(v2_file, nullptr);
    EXPECT_EQ(v2_file->path, expected_file_utf8);

    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, UnicodeSupplementaryAndExtendedSync) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    constexpr std::array<std::pair<std::string_view, std::string_view>, 4>
        files{{
            {"高松灯/カード💝.png", "card from A"},
            {"Icons/Karyl💝.png", "Karyl from A"},
            {"Icons/𝑬𝒎𝒊𝒍𝒊𝒂.txt", "Emilia from A"},
            {"Icons/𓆩🌸𓆪.txt", "flower from A"},
        }};
    for (const auto& [path, contents] : files) {
        kasumi::test::write_text(client_local_dir(a) /
                                     kasumi::platform::path::from_utf8(path),
                                 contents);
    }

    ASSERT_TRUE(sync_pair_succeeds(a, b));
    for (const auto& [path, contents] : files) {
        SCOPED_TRACE(path);
        expect_file(b, path, contents);
    }

    constexpr std::string_view modified = "高松灯/カード💝.png";
    constexpr std::string_view added = "高松灯/千早愛音🌸.txt";
    kasumi::test::write_text(client_local_dir(b) /
                                 kasumi::platform::path::from_utf8(modified),
                             "card updated on B with Unicode path");
    kasumi::test::write_text(client_local_dir(b) /
                                 kasumi::platform::path::from_utf8(added),
                             "new file from B");

    ASSERT_TRUE(sync_pair_succeeds(b, a));
    expect_file(a, modified, "card updated on B with Unicode path");
    expect_file(a, added, "new file from B");
    for (const auto& [path, contents] : files) {
        SCOPED_TRACE(path);
        if (path != modified) {
            expect_file(a, path, contents);
        }
    }
    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, CreatesSubtreesAndEmptyDirectoriesInBothDirections) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "keep.txt", "keep");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    kasumi::test::write_text(client_local_dir(a) / "new/a.txt", "a");
    kasumi::test::write_text(client_local_dir(a) / "new/nested/b.txt", "b");
    make_directory(client_local_dir(a) / "empty");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_file(b, "new/a.txt", "a");
    expect_file(b, "new/nested/b.txt", "b");
    EXPECT_TRUE(std::filesystem::is_directory(client_local_dir(b) / "empty"));

    kasumi::test::write_text(client_local_dir(b) / "from-b.txt", "from B");
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));
    expect_file(a, "from-b.txt", "from B");
    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, BidirectionalUpdatesConverge) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto result = kasumi::test::scenarios::bidirectional_update(
        shared_scenario(scenario, a, b, "bidirectional-update"));
    ASSERT_TRUE(result.has_value()) << result.error();
}

TEST(H3LocalSyncTest, DeletesRootFilesAndPreservesAnEmptyRoot) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto result = kasumi::test::scenarios::logical_delete(
        shared_scenario(scenario, a, b, "logical-delete"));
    ASSERT_TRUE(result.has_value()) << result.error();
    EXPECT_TRUE(std::filesystem::is_directory(client_local_dir(a)));
    EXPECT_TRUE(std::filesystem::is_directory(client_local_dir(b)));
}

TEST(H3LocalSyncTest, DeletesEmptyNestedDeepAndMixedDirectories) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    make_directory(client_local_dir(a) / "empty");
    kasumi::test::write_text(client_local_dir(a) / "single/file.txt", "single");
    kasumi::test::write_text(client_local_dir(a) / "nested/b/c.txt", "c");
    kasumi::test::write_text(client_local_dir(a) / "nested/d.txt", "d");
    kasumi::test::write_text(client_local_dir(a) / "deep/a/b/c/file.txt",
                             "deep");
    kasumi::test::write_text(client_local_dir(a) / "mixed/gamma.txt", "gamma");
    kasumi::test::write_text(client_local_dir(a) / "other/keep.txt", "keep");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    remove_directory(b, "empty");
    remove_file(b, "single/file.txt");
    remove_directory(b, "single");
    remove_file(b, "nested/b/c.txt");
    remove_directory(b, "nested/b");
    remove_file(b, "nested/d.txt");
    remove_directory(b, "nested");
    remove_file(b, "deep/a/b/c/file.txt");
    remove_directory(b, "deep/a/b/c");
    remove_directory(b, "deep/a/b");
    remove_directory(b, "deep/a");
    remove_directory(b, "deep");
    remove_file(b, "mixed/gamma.txt");
    remove_directory(b, "mixed");
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));

    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    for (const auto path :
         {"empty", "single", "nested", "deep", "mixed", "mixed/gamma.txt"}) {
        expect_absent(a, path);
        expect_remote_absent(*observed_remote, path);
    }
    expect_file(a, "other/keep.txt", "keep");
    expect_remote_present(*observed_remote, "other/keep.txt");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, UnilateralFileAndDirectoryReplacementsConverge) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "node", "file");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    remove_file(a, "node");
    kasumi::test::write_text(client_local_dir(a) / "node/child.txt", "child");
    ASSERT_TRUE(sync_succeeds(a));
    auto receive_directory = sync(b);
    ASSERT_TRUE(receive_directory.has_value()) << receive_directory.error();
    EXPECT_TRUE(std::filesystem::is_directory(client_local_dir(b) / "node"));
    expect_file(b, "node/child.txt", "child");

    remove_file(b, "node/child.txt");
    remove_directory(b, "node");
    kasumi::test::write_text(client_local_dir(b) / "node", "file again");
    auto publish_file = sync(b);
    ASSERT_TRUE(publish_file.has_value()) << publish_file.error();
    expect_file(b, "node", "file again");
    auto receive_file = sync(a);
    ASSERT_TRUE(receive_file.has_value()) << receive_file.error();
    expect_file(a, "node", "file again");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, ConcurrentTypeChangePreservesEditedFileAndDirectory) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    kasumi::test::write_text(client_local_dir(a) / "node", "original");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    remove_file(a, "node");
    kasumi::test::write_text(client_local_dir(a) / "node/child",
                             "directory branch");
    kasumi::test::write_text(client_local_dir(b) / "node",
                             "edited file branch");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));
    expect_file(a, "node/child", "directory branch");
    expect_file(a, "node.kasumiconflict_local", "edited file branch");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, IgnoreFilesStayLocalAcrossRemoteDeletes) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "ignored.txt\n");
    kasumi::test::write_text(client_local_dir(a) / "ignored.txt", "local-only");
    kasumi::test::write_text(client_local_dir(a) / "keep.txt", "keep");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_absent(b, "ignored.txt");
    expect_file(b, "keep.txt", "keep");

    remove_file(b, "keep.txt");
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));
    expect_absent(a, "keep.txt");
    expect_file(a, "ignored.txt", "local-only");
    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    expect_remote_absent(*observed_remote, "ignored.txt");
    expect_converged(scenario, {&a, &b});
}

TEST(H3LocalSyncTest, RemoteDirectoryDeletePreservesIgnoredDescendants) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "Projetos/main.cpp",
                             "managed");
    auto initial_a = sync(a);
    ASSERT_TRUE(initial_a.has_value()) << initial_a.error();
    auto initial_b = sync(b);
    ASSERT_TRUE(initial_b.has_value()) << initial_b.error();

    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "Projetos/*.cache\n");
    kasumi::test::write_text(client_local_dir(a) / "Projetos/teste.cache",
                             "local-only cache");
    auto ignore_a = sync(a);
    ASSERT_TRUE(ignore_a.has_value()) << ignore_a.error();
    auto ignore_b = sync(b);
    ASSERT_TRUE(ignore_b.has_value()) << ignore_b.error();

    remove_file(b, "Projetos/main.cpp");
    remove_directory(b, "Projetos");
    ASSERT_TRUE(sync_succeeds(b));
    const auto synchronized = sync(a);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();

    expect_absent(a, "Projetos/main.cpp");
    expect_file(a, "Projetos/teste.cache", "local-only cache");
    EXPECT_TRUE(
        std::filesystem::is_directory(client_local_dir(a) / "Projetos"));
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_absent(*observed, "Projetos");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, RemoteDirectoryRenamePreservesIgnoredDescendants) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "Projetos/main.cpp",
                             "managed");
    auto initial_a = sync(a);
    ASSERT_TRUE(initial_a.has_value()) << initial_a.error();
    auto initial_b = sync(b);
    ASSERT_TRUE(initial_b.has_value()) << initial_b.error();
    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "Projetos/*.cache\n");
    kasumi::test::write_text(client_local_dir(a) / "Projetos/teste.cache",
                             "local-only cache");
    auto ignore_a = sync(a);
    ASSERT_TRUE(ignore_a.has_value()) << ignore_a.error();
    auto ignore_b = sync(b);
    ASSERT_TRUE(ignore_b.has_value()) << ignore_b.error();

    std::error_code error;
    std::filesystem::create_directories(client_local_dir(b) / "Projects",
                                        error);
    ASSERT_FALSE(error) << error.message();
    std::filesystem::rename(client_local_dir(b) / "Projetos/main.cpp",
                            client_local_dir(b) / "Projects/main.cpp",
                            error);
    ASSERT_FALSE(error) << error.message();
    remove_directory(b, "Projetos");
    ASSERT_TRUE(sync_succeeds(b));
    const auto synchronized = sync(a);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();

    expect_file(a, "Projects/main.cpp", "managed");
    expect_file(a, "Projetos/teste.cache", "local-only cache");
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_present(*observed, "Projects/main.cpp");
    expect_remote_absent(*observed, "Projetos");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, ManagedFileBecomingIgnoredSurvivesRemoteDirectoryRename) {
    exercise_managed_to_ignored_residual(true);
}

TEST(H3LocalSyncTest,
     ManagedFileBecomingIgnoredSurvivesRemoteDirectoryDeletion) {
    exercise_managed_to_ignored_residual(false);
}

TEST(H3LocalSyncTest, NewDirectoryWithOnlyIgnoredEntriesIsNotPublished) {
    auto scenario = make_scenario();
    const auto client = make_client(scenario, "a");

    kasumi::test::write_text(client_local_dir(client) / ".kasumiignore",
                             "novo/*.cache\n");
    kasumi::test::write_text(client_local_dir(client) / "novo/teste.cache",
                             "local-only cache");
    const auto synchronized = sync(client);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();

    expect_file(client, "novo/teste.cache", "local-only cache");
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_absent(*observed, "novo");
    expect_remote_absent(*observed, "novo/teste.cache");
    auto accepted = state(client);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    ASSERT_TRUE(accepted->has_value());
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "novo"), nullptr);
    expect_fixed_point(scenario, client);

    kasumi::test::write_text(client_local_dir(client) / "novo/managed.txt",
                             "managed content");
    const auto materialized = sync(client);
    ASSERT_TRUE(materialized.has_value()) << materialized.error();
    expect_file(client, "novo/managed.txt", "managed content");
    expect_file(client, "novo/teste.cache", "local-only cache");
    observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_present(*observed, "novo");
    expect_remote_present(*observed, "novo/managed.txt");
    expect_remote_absent(*observed, "novo/teste.cache");
    expect_fixed_point(scenario, client);
}

TEST(H3LocalSyncTest, RemoteDirectoryIsKeptForIgnoredOnlyLocalChildren) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "dados/seed.txt", "seed");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "dados/*.cache\n");
    kasumi::test::write_text(client_local_dir(a) / "dados/local.cache",
                             "local-only cache");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    remove_file(b, "dados/seed.txt");
    ASSERT_TRUE(sync_succeeds(b));
    const auto synchronized = sync(a);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();

    expect_file(a, "dados/local.cache", "local-only cache");
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_present(*observed, "dados");
    expect_remote_absent(*observed, "dados/seed.txt");
    expect_remote_absent(*observed, "dados/local.cache");
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest,
     MoveOfLastManagedFileLeavesNestedIgnoredDirectoriesLocal) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "antigo/src/main.cpp",
                             "managed");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "antigo/src/backup/*.bak\n");
    kasumi::test::write_text(client_local_dir(a) /
                                 "antigo/src/backup/arquivo.bak",
                             "local-only backup");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    std::error_code error;
    std::filesystem::create_directories(client_local_dir(b) / "novo/src",
                                        error);
    ASSERT_FALSE(error) << error.message();
    std::filesystem::rename(client_local_dir(b) / "antigo/src/main.cpp",
                            client_local_dir(b) / "novo/src/main.cpp",
                            error);
    ASSERT_FALSE(error) << error.message();
    remove_directory(b, "antigo/src");
    remove_directory(b, "antigo");
    ASSERT_TRUE(sync_succeeds(b));

    auto runtime =
        kasumi::runtime::resolve(client_environment(a).app_data_dir,
                                 client_name(a),
                                 kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().detail;
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(std::get<1>(scenario)));
    ASSERT_TRUE(storage.has_value()) << storage.error().message;
    const auto input =
        kasumi::application::observation::collect_reconciliation_input(
            *runtime, *storage, decode_key(), false);
    ASSERT_TRUE(input.has_value()) << input.error().detail;
    const auto preview = kasumi::reconciliation::reconcile(*input);
    ASSERT_TRUE(preview.has_value()) << preview.error().detail;
    EXPECT_TRUE(std::ranges::any_of(
        preview->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::MoveLocal &&
                   operation.path == "antigo/src/main.cpp" &&
                   operation.alt_path == "novo/src/main.cpp";
        }));

    const auto synchronized = sync(a);
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error();
    expect_file(a, "novo/src/main.cpp", "managed");
    expect_file(a, "antigo/src/backup/arquivo.bak", "local-only backup");
    EXPECT_TRUE(std::filesystem::is_directory(client_local_dir(a) / "antigo"));
    EXPECT_TRUE(
        std::filesystem::is_directory(client_local_dir(a) / "antigo/src"));
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_present(*observed, "novo/src/main.cpp");
    expect_remote_absent(*observed, "antigo");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest,
     IgnoredFileModifiedRemotelyDoesNotCauseCompositionMismatch) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    // Initially both sync desktop.ini and file.txt
    kasumi::test::write_text(client_local_dir(a) / "desktop.ini",
                             "initial_desktop_ini");
    kasumi::test::write_text(client_local_dir(a) / "file.txt", "file");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_file(b, "desktop.ini", "initial_desktop_ini");

    // Client A now ignores desktop.ini
    kasumi::test::write_text(client_local_dir(a) / ".kasumiignore",
                             "desktop.ini\n");
    kasumi::test::write_text(client_local_dir(a) / "desktop.ini",
                             "local_a_ini");

    // Client B modifies desktop.ini remotely (c != b)
    kasumi::test::write_text(client_local_dir(b) / "desktop.ini",
                             "modified_remote_desktop_ini_longer");
    ASSERT_TRUE(sync_succeeds(b));

    // Client A syncs: must succeed without CompositionMismatch!
    ASSERT_TRUE(sync_succeeds(a));
    // Local file on client A remains intact
    expect_file(a, "desktop.ini", "local_a_ini");

    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    expect_remote_absent(*observed_remote, "desktop.ini");
}

TEST(H3LocalSyncTest, FreshClientPreexistingRemoteIgnoredDirectoryConverges) {
    auto scenario = make_scenario();
    const auto seed = make_client(scenario, "seed");
    seed_remote_ignore_vault(scenario, seed);

    const auto fresh = make_client(scenario, "fresh");
    const auto initial_state = state(fresh);
    ASSERT_TRUE(initial_state.has_value()) << initial_state.error();
    ASSERT_FALSE(initial_state->has_value());
    ASSERT_FALSE(
        std::filesystem::exists(client_local_dir(fresh) / ".kasumiignore"));

    const auto local_only =
        client_local_dir(fresh) / "Screenshots" / "local-only.png";
    kasumi::test::write_text(local_only, "keep this ignored file");
    const auto initial_physical_tree =
        kasumi::application::observation::scanner::scan_result(
            client_local_dir(fresh));
    ASSERT_TRUE(initial_physical_tree.has_value());
    EXPECT_NE(kasumi::find_row(initial_physical_tree->snapshot, "Screenshots"),
              nullptr);
    EXPECT_NE(kasumi::find_row(initial_physical_tree->snapshot,
                               "Screenshots/local-only.png"),
              nullptr);

    auto runtime =
        kasumi::runtime::resolve(client_environment(fresh).app_data_dir,
                                 client_name(fresh),
                                 kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().detail;
    const auto& remote_path = std::get<1>(scenario);
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(remote_path));
    ASSERT_TRUE(storage.has_value()) << storage.error().message;
    const auto key = decode_key();
    const auto input =
        kasumi::application::observation::collect_reconciliation_input(
            *runtime, *storage, key, false);
    ASSERT_TRUE(input.has_value()) << input.error().detail;
    EXPECT_NE(kasumi::find_row(input->storage.tree, ".kasumiignore"), nullptr);
    EXPECT_EQ(kasumi::find_row(input->local_tree, "Screenshots"), nullptr);
    EXPECT_EQ(kasumi::find_row(input->local_tree, "Screenshots/local-only.png"),
              nullptr);
    EXPECT_TRUE(kasumi::ignore::is_ignored(
        "Screenshots/local-only.png", input->ignore_list, false));
    const auto preview = kasumi::reconciliation::reconcile(*input);
    ASSERT_TRUE(preview.has_value()) << preview.error().detail;
    ASSERT_EQ(input->storage.tree.rows.size(), 4U);
    ASSERT_EQ(preview->candidate_shared_tree.rows.size(), 4U);
    EXPECT_FALSE(preview->requires_publication);
    EXPECT_FALSE(std::ranges::any_of(
        preview->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Upload;
        }));
    EXPECT_EQ(kasumi::find_row(preview->candidate_shared_tree, "Screenshots"),
              nullptr)
        << "candidate contains the pre-existing ignored directory";
    EXPECT_EQ(kasumi::find_row(preview->candidate_shared_tree,
                               "Screenshots/local-only.png"),
              nullptr)
        << "candidate contains local-only ignored content";
    EXPECT_FALSE(std::ranges::any_of(
        preview->plan.operations,
        [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Upload &&
                   kasumi::platform::path::to_logical_utf8(operation.path) ==
                       "Screenshots/local-only.png";
        }))
        << "plan uploads local-only ignored content";
    EXPECT_FALSE(std::ranges::any_of(
        preview->pending_materializations, [](const kasumi::NodeRow& row) {
            return row.path == "Screenshots" ||
                   row.path.starts_with("Screenshots/");
        }));

    const auto remote_before = remote(scenario);
    ASSERT_TRUE(remote_before.has_value()) << remote_before.error();
    const auto identifiers_before = remote_identifiers(scenario);
    ASSERT_TRUE(identifiers_before.has_value()) << identifiers_before.error();
    const auto* ignored_row = kasumi::find_row(initial_physical_tree->snapshot,
                                               "Screenshots/local-only.png");
    ASSERT_NE(ignored_row, nullptr);
    const auto ignored_content_id =
        kasumi::crypto::content_identifier(key, ignored_row->hash);
    EXPECT_EQ(std::ranges::find(*identifiers_before, ignored_content_id),
              identifiers_before->end());
    const auto synchronized = sync(fresh);
    if (!synchronized) {
        ADD_FAILURE() << synchronized.error();
        EXPECT_FALSE(
            std::filesystem::exists(client_local_dir(fresh) / ".kasumiignore"))
            << "rollback must restore the pre-sync local namespace";
    }

    expect_file(fresh, "Screenshots/local-only.png", "keep this ignored file");
    auto accepted = state(fresh);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    EXPECT_TRUE(accepted->has_value())
        << "successful first sync must persist accepted state";
    if (accepted->has_value()) {
        EXPECT_TRUE((*accepted)->pending_materializations.empty());
        EXPECT_EQ(kasumi::find_row((*accepted)->tree, "Screenshots"), nullptr);
        EXPECT_EQ(
            kasumi::find_row((*accepted)->tree, "Screenshots/local-only.png"),
            nullptr);
    }

    auto observed_after = remote(scenario);
    ASSERT_TRUE(observed_after.has_value()) << observed_after.error();
    EXPECT_EQ(observed_after->logical_heads, remote_before->logical_heads);
    EXPECT_EQ(observed_after->effective_tree, remote_before->effective_tree);
    expect_remote_absent(*observed_after, "Screenshots");
    expect_remote_present(*observed_after, "Alpha.jpg");
    expect_remote_present(*observed_after, "Zulu.jpg");
    const auto identifiers_after = remote_identifiers(scenario);
    ASSERT_TRUE(identifiers_after.has_value()) << identifiers_after.error();
    EXPECT_EQ(*identifiers_after, *identifiers_before)
        << "no remote writes are expected: preview has no Upload or "
           "publication";
    EXPECT_EQ(std::ranges::find(*identifiers_after, ignored_content_id),
              identifiers_after->end())
        << "first sync must not upload local-only ignored content";
    auto materialized =
        kasumi::application::observation::collect_local_observation(
            client_local_dir(fresh), input->ignore_list);
    ASSERT_TRUE(materialized.has_value());
    ASSERT_EQ(materialized->snapshot.rows.size(),
              preview->candidate_shared_tree.rows.size());
    for (std::size_t index = 0; index < materialized->snapshot.rows.size();
         ++index) {
        const auto& actual = materialized->snapshot.rows[index];
        const auto& expected = preview->candidate_shared_tree.rows[index];
        EXPECT_EQ(actual.path, expected.path);
        EXPECT_EQ(actual.hash, expected.hash);
        EXPECT_EQ(actual.size, expected.size);
        EXPECT_EQ(actual.is_directory, expected.is_directory);
    }
}

TEST(H3LocalSyncTest,
     FreshClientWithoutPreexistingRemoteIgnoredDirectoryConverges) {
    auto scenario = make_scenario();
    const auto seed = make_client(scenario, "seed");
    seed_remote_ignore_vault(scenario, seed);

    const auto fresh = make_client(scenario, "fresh");
    const auto initial_state = state(fresh);
    ASSERT_TRUE(initial_state.has_value()) << initial_state.error();
    ASSERT_FALSE(initial_state->has_value());
    ASSERT_FALSE(
        std::filesystem::exists(client_local_dir(fresh) / "Screenshots"));
    const auto identifiers_before = remote_identifiers(scenario);
    ASSERT_TRUE(identifiers_before.has_value()) << identifiers_before.error();

    ASSERT_TRUE(sync_succeeds(fresh));
    expect_file(fresh, ".kasumiignore", "/Screenshots/\n");
    expect_file(fresh, "Alpha.jpg", "alpha");
    expect_file(fresh, "Zulu.jpg", "zulu");

    auto accepted = state(fresh);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    ASSERT_TRUE(accepted->has_value());
    EXPECT_TRUE((*accepted)->pending_materializations.empty());
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "Screenshots"), nullptr);
    auto observed_after = remote(scenario);
    ASSERT_TRUE(observed_after.has_value()) << observed_after.error();
    expect_remote_absent(*observed_after, "Screenshots");
    EXPECT_EQ((*accepted)->tree, observed_after->effective_tree);
    const auto identifiers_after = remote_identifiers(scenario);
    ASSERT_TRUE(identifiers_after.has_value()) << identifiers_after.error();
    EXPECT_EQ(*identifiers_after, *identifiers_before);
}

TEST(H3LocalSyncTest, RemoteIgnoreChangeOverridesStaleLocalProjection) {
    auto scenario = make_scenario();
    const auto seed = make_client(scenario, "seed");
    seed_remote_ignore_vault(scenario, seed);
    const auto client = make_client(scenario, "stale-ignore");
    ASSERT_TRUE(sync_succeeds(client));

    const auto local_only = client_local_dir(client) / "Cache" / "local.txt";
    kasumi::test::write_text(local_only, "keep while ignored remotely");
    kasumi::test::write_text(client_local_dir(seed) / ".kasumiignore",
                             "/Cache/\n");
    ASSERT_TRUE(sync_succeeds(seed));

    auto runtime =
        kasumi::runtime::resolve(client_environment(client).app_data_dir,
                                 client_name(client),
                                 kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().detail;
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(std::get<1>(scenario)));
    ASSERT_TRUE(storage.has_value()) << storage.error().message;
    const auto key = decode_key();
    const auto input =
        kasumi::application::observation::collect_reconciliation_input(
            *runtime, *storage, key, false);
    ASSERT_TRUE(input.has_value()) << input.error().detail;
    EXPECT_TRUE(kasumi::ignore::is_ignored(
        "Cache/local.txt", input->ignore_list, false));
    EXPECT_EQ(kasumi::find_row(input->local_tree, "Cache"), nullptr);
    EXPECT_EQ(kasumi::find_row(input->local_tree, "Cache/local.txt"), nullptr);
    const auto preview = kasumi::reconciliation::reconcile(*input);
    ASSERT_TRUE(preview.has_value()) << preview.error().detail;
    EXPECT_FALSE(std::ranges::any_of(
        preview->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Upload &&
                   kasumi::platform::path::to_logical_utf8(operation.path) ==
                       "Cache/local.txt";
        }));
    ASSERT_TRUE(sync_succeeds(client));
    expect_file(client, "Cache/local.txt", "keep while ignored remotely");
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    expect_remote_absent(*observed, "Cache");
}

TEST(H3LocalSyncTest, MissingAuthenticatedRemoteIgnoreFailsClosed) {
    auto scenario = make_scenario();
    const auto seed = make_client(scenario, "seed");
    seed_remote_ignore_vault(scenario, seed);
    const auto fresh = make_client(scenario, "fresh-missing-ignore");
    kasumi::test::write_text(client_local_dir(fresh) / "Screenshots" /
                                 "local-only.png",
                             "keep this ignored file");

    auto before = remote(scenario);
    ASSERT_TRUE(before.has_value()) << before.error();
    const auto* ignore_row =
        kasumi::find_row(before->effective_tree, ".kasumiignore");
    ASSERT_NE(ignore_row, nullptr);
    const auto key = decode_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto ignore_id =
        kasumi::application::history_storage::content_object(
            layout, kasumi::crypto::content_identifier(key, ignore_row->hash));
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(std::get<1>(scenario)));
    ASSERT_TRUE(storage.has_value()) << storage.error().message;
    ASSERT_TRUE(kasumi::transport::remove(*storage, ignore_id));

    auto runtime =
        kasumi::runtime::resolve(client_environment(fresh).app_data_dir,
                                 client_name(fresh),
                                 kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime.has_value()) << runtime.error().detail;
    const auto input =
        kasumi::application::observation::collect_reconciliation_input(
            *runtime, *storage, key, false);
    ASSERT_FALSE(input.has_value());
    EXPECT_NE(input.error().detail.find("authenticated remote .kasumiignore"),
              std::string::npos);
    expect_file(fresh, "Screenshots/local-only.png", "keep this ignored file");
    auto accepted = state(fresh);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    EXPECT_FALSE(accepted->has_value());
}

TEST(H3LocalSyncTest,
     IdenticalKasumiIgnoreMtimeDoesNotBlockUnrelatedPublication) {
    auto scenario = make_scenario();
    const auto client = make_client(scenario, "mtime-regression");
    const auto ignore = client_local_dir(client) / ".kasumiignore";
    kasumi::test::write_text(ignore, "ignored.txt\n");

    ASSERT_TRUE(sync_succeeds(client));

    auto before = remote(scenario);
    ASSERT_TRUE(before.has_value()) << before.error();
    const auto* before_ignore =
        kasumi::find_row(before->effective_tree, ".kasumiignore");
    ASSERT_NE(before_ignore, nullptr);
    const auto original_hash = before_ignore->hash;
    const auto original_size = before_ignore->size;
    const auto before_native_mtime =
        kasumi::platform::metadata::file_time_from_unix_nanoseconds(
            before_ignore->mtime);
    ASSERT_TRUE(before_native_mtime.has_value());
    using FileDuration = std::filesystem::file_time_type::duration;
    const auto local_subsecond =
        *before_native_mtime +
        std::chrono::duration_cast<FileDuration>(
            std::chrono::seconds{1} + std::chrono::nanoseconds{915178000});
    const auto written = kasumi::platform::metadata::set_last_write_time(
        ignore, local_subsecond);
    ASSERT_TRUE(written.has_value()) << written.error();
    const auto observed_local_mtime =
        kasumi::platform::metadata::last_write_time(ignore);
    ASSERT_TRUE(observed_local_mtime.has_value());
    const auto observed_local_mtime_ns =
        kasumi::platform::metadata::unix_nanoseconds(*observed_local_mtime);
    ASSERT_TRUE(observed_local_mtime_ns.has_value());
    ASSERT_NE(*observed_local_mtime_ns, before_ignore->mtime);

    kasumi::test::write_text(client_local_dir(client) / "B.txt", "new");
    ASSERT_TRUE(sync_succeeds(client));

    auto after = remote(scenario);
    ASSERT_TRUE(after.has_value()) << after.error();
    const auto* after_ignore =
        kasumi::find_row(after->effective_tree, ".kasumiignore");
    ASSERT_NE(after_ignore, nullptr);
    EXPECT_EQ(after_ignore->hash, original_hash);
    EXPECT_EQ(after_ignore->size, original_size);
    EXPECT_EQ(after_ignore->mtime, *observed_local_mtime_ns);
    expect_remote_present(*after, "B.txt");
    EXPECT_FALSE(after->has_conflicts);
    expect_file(client, ".kasumiignore", "ignored.txt\n");
    expect_file(client, "B.txt", "new");
    expect_fixed_point(scenario, client);
}

TEST(H3LocalSyncTest, EquivalentFileMtimeDriftSucceedsWithoutPublication) {
    auto scenario = make_scenario();
    const auto client = make_client(scenario, "mtime-drift-no-pub");
    const auto ignore = client_local_dir(client) / ".kasumiignore";
    kasumi::test::write_text(ignore, "ignored.txt\n");

    ASSERT_TRUE(sync_succeeds(client));

    auto before = remote(scenario);
    ASSERT_TRUE(before.has_value()) << before.error();
    const auto* before_ignore =
        kasumi::find_row(before->effective_tree, ".kasumiignore");
    ASSERT_NE(before_ignore, nullptr);
    const auto original_hash = before_ignore->hash;
    const auto original_size = before_ignore->size;

    const auto before_native_mtime =
        kasumi::platform::metadata::file_time_from_unix_nanoseconds(
            before_ignore->mtime);
    ASSERT_TRUE(before_native_mtime.has_value());
    using FileDuration = std::filesystem::file_time_type::duration;
    const auto local_subsecond =
        *before_native_mtime + std::chrono::duration_cast<FileDuration>(
                                   std::chrono::nanoseconds{685272100});
    const auto written = kasumi::platform::metadata::set_last_write_time(
        ignore, local_subsecond);
    ASSERT_TRUE(written.has_value()) << written.error();

    ASSERT_TRUE(sync_succeeds(client));

    auto after = remote(scenario);
    ASSERT_TRUE(after.has_value()) << after.error();
    const auto* after_ignore =
        kasumi::find_row(after->effective_tree, ".kasumiignore");
    ASSERT_NE(after_ignore, nullptr);
    EXPECT_EQ(after_ignore->hash, original_hash);
    EXPECT_EQ(after_ignore->size, original_size);
    EXPECT_FALSE(after->has_conflicts);
    expect_fixed_point(scenario, client);
}

TEST(SyncPathTest, LongTemporaryCiphertextPathIsHandledSafely) {
    auto scenario = make_scenario();
    const auto client =
        make_client_at_root_length(scenario, "long-staging", 146);
    constexpr std::string_view contents = "long staging path upload";
    kasumi::test::write_text(client_local_dir(client) / "long.txt", contents);
    const auto long_name = std::string(128, 'n') + ".txt";
    kasumi::test::write_text(client_local_dir(client) / long_name, "name");

    const auto synchronized = sync(client);
    ASSERT_TRUE(synchronized.has_value())
        << (synchronized ? "" : synchronized.error());
    auto observed = remote(scenario);
    ASSERT_TRUE(observed.has_value()) << observed.error();
    const auto* row = kasumi::find_row(observed->effective_tree, "long.txt");
    ASSERT_NE(row, nullptr);
    EXPECT_EQ(row->hash, kasumi::hasher::hash_string(contents));
    EXPECT_EQ(row->size, contents.size());
    EXPECT_NE(kasumi::find_row(observed->effective_tree, long_name), nullptr);
}

TEST(H3LocalSyncTest, HundredMiBContentRoundTripAndLocalSync) {
    auto scenario = make_scenario();
    const auto first = make_client_at_root_length(scenario, "a", 104);
    const auto second = make_client_at_root_length(scenario, "b", 104);
    const auto payload = client_local_dir(first) / "large.bin";
    const auto scratch = kasumi::test::workspace_path(std::get<0>(scenario),
                                                      "large-file-crypto");
    make_directory(scratch);
    const auto encrypted = scratch / "large.enc";
    const auto decrypted = scratch / "large.dec";
    const auto key = decode_key();

    write_deterministic_payload(payload, 1);
    const auto original_hash = kasumi::crypto::content::hash_file(payload);
    ASSERT_TRUE(original_hash.has_value());
    ASSERT_TRUE(kasumi::crypto::encrypt_file(payload, encrypted, key));
    ASSERT_TRUE(kasumi::crypto::decrypt_file(encrypted, decrypted, key));
    const auto decrypted_hash = kasumi::crypto::content::hash_file(decrypted);
    ASSERT_TRUE(decrypted_hash.has_value());
    EXPECT_EQ(*decrypted_hash, *original_hash);

    ASSERT_TRUE(sync_succeeds(first));
    auto initial_remote = remote(scenario);
    ASSERT_TRUE(initial_remote.has_value()) << initial_remote.error();
    const auto* initial_row =
        kasumi::find_row(initial_remote->effective_tree, "large.bin");
    ASSERT_NE(initial_row, nullptr);
    EXPECT_EQ(initial_row->size, 100U * 1024U * 1024U);
    EXPECT_EQ(initial_row->hash, *original_hash);

    write_deterministic_payload(payload, 2);
    const auto updated_hash = kasumi::crypto::content::hash_file(payload);
    ASSERT_TRUE(updated_hash.has_value());
    ASSERT_NE(*updated_hash, *original_hash);
    ASSERT_TRUE(sync_pair_succeeds(first, second));
    const auto materialized_hash = kasumi::crypto::content::hash_file(
        client_local_dir(second) / "large.bin");
    ASSERT_TRUE(materialized_hash.has_value());
    EXPECT_EQ(*materialized_hash, *updated_hash);
    auto updated_remote = remote(scenario);
    ASSERT_TRUE(updated_remote.has_value()) << updated_remote.error();
    const auto* updated_row =
        kasumi::find_row(updated_remote->effective_tree, "large.bin");
    ASSERT_NE(updated_row, nullptr);
    EXPECT_EQ(updated_row->hash, *updated_hash);
    EXPECT_EQ(updated_row->size, 100U * 1024U * 1024U);
}

TEST(ScannerPropagationTest, HybridObservationFailsBeforeRemoteMutation) {
    using namespace kasumi::test;
    auto scenario = make_scenario();
    const auto client = make_client(scenario, "hybrid-first");
    const auto file = client_local_dir(client) / "large.bin";
    write_large_file(file);
    const auto initial_hash = independent_file_hash(file);
    auto runtime =
        kasumi::runtime::resolve(client_environment(client).app_data_dir,
                                 client_name(client),
                                 kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime);
    kasumi::Hash hybrid_hash;
    {
        UnavailableFingerprint unavailable(file);
        HashMutation mutation(file, [&] {
            mutate_large_file(file, FileMutation::Overwrite);
        });
        const auto result = sync(client);
        ASSERT_FALSE(result);
        EXPECT_NE(result.error().find("file changed while being read"),
                  std::string::npos);
        ASSERT_EQ(mutation.mutations, 1U);
        ASSERT_EQ(mutation.hashes.size(), 1U);
        hybrid_hash = mutation.hashes.front();
    }

    const auto final_hash = independent_file_hash(file);
    ASSERT_NE(hybrid_hash, initial_hash);
    ASSERT_NE(hybrid_hash, final_hash);
    const auto identifiers = remote_identifiers(scenario);
    ASSERT_TRUE(identifiers);
    EXPECT_TRUE(identifiers->empty());
    const auto stored = state(client);
    ASSERT_TRUE(stored);
    EXPECT_FALSE(stored->has_value());
    expect_no_transaction_artifacts(*runtime);
}

TEST(H3LocalSyncTest, RemoteDeletePreservesLocalConcurrentModification) {
    {
        auto scenario = make_scenario();
        const auto [a, b] = make_client_pair(scenario);

        kasumi::test::write_text(client_local_dir(a) / "dir/file.txt", "V1");
        ASSERT_TRUE(sync_succeeds(a));
        ASSERT_TRUE(sync_succeeds(b));
        remove_file(b, "dir/file.txt");
        remove_directory(b, "dir");
        ASSERT_TRUE(sync_succeeds(b, /*allow_empty_local=*/true));

        kasumi::test::write_text(client_local_dir(a) / "dir/file.txt",
                                 "V2-local");
        auto preserve_local = sync(a);
        ASSERT_TRUE(preserve_local.has_value()) << preserve_local.error();
        ASSERT_TRUE(sync_succeeds(b));
        expect_file(b, "dir/file.txt", "V2-local");
        auto observed_remote = remote(scenario);
        ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
        expect_remote_present(*observed_remote, "dir/file.txt");
        expect_converged(scenario, {&a, &b});
        expect_fixed_point(scenario, a);
    }

    {
        auto scenario = make_scenario();
        const auto [a, b] = make_client_pair(scenario);

        kasumi::test::write_text(client_local_dir(a) / "root.txt", "R1");
        ASSERT_TRUE(sync_succeeds(a));
        ASSERT_TRUE(sync_succeeds(b));
        remove_file(b, "root.txt");
        ASSERT_TRUE(sync_succeeds(b, /*allow_empty_local=*/true));

        kasumi::test::write_text(client_local_dir(a) / "root.txt", "R2-local");
        ASSERT_TRUE(sync_succeeds(a));
        ASSERT_TRUE(sync_succeeds(b));
        expect_absent(a, "root.txt");
        expect_absent(b, "root.txt");
        expect_file(b, "root.txt.kasumiconflict_local", "R2-local");
        expect_converged(scenario, {&a, &b});
    }
}

TEST(H3LocalSyncTest, SameFileModifyModifyPreservesBothVersions) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto result = kasumi::test::scenarios::two_client_conflict(
        shared_scenario(scenario, a, b, "two-client-conflict"));
    ASSERT_TRUE(result.has_value()) << result.error();
}

TEST(H3LocalSyncTest, IndependentFileChangesConvergeWithoutFalseConflict) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "a.txt", "A1");
    kasumi::test::write_text(client_local_dir(a) / "b.txt", "B1");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    kasumi::test::write_text(client_local_dir(a) / "a.txt", "A2");
    kasumi::test::write_text(client_local_dir(b) / "b.txt", "B2");
    ASSERT_TRUE(sync_succeeds(a)); // A publishes a2.
    ASSERT_TRUE(sync_succeeds(b)); // B publishes the merge of a2 and b2.
    ASSERT_TRUE(sync_succeeds(a)); // A fetches the new head from B.

    expect_file(a, "a.txt", "A2");
    expect_file(a, "b.txt", "B2");
    expect_file(b, "a.txt", "A2");
    expect_file(b, "b.txt", "B2");
    expect_absent(a, "a.txt.kasumiconflict_local");
    expect_absent(a, "a.txt.kasumiconflict_remote");
    expect_absent(a, "b.txt.kasumiconflict_local");
    expect_absent(a, "b.txt.kasumiconflict_remote");
    expect_absent(b, "a.txt.kasumiconflict_local");
    expect_absent(b, "a.txt.kasumiconflict_remote");
    expect_absent(b, "b.txt.kasumiconflict_local");
    expect_absent(b, "b.txt.kasumiconflict_remote");
    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    expect_remote_present(*observed_remote, "a.txt");
    expect_remote_present(*observed_remote, "b.txt");

    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, RemoteModifyAndLocalDeletePreservesRemoteContent) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "file.txt", "BASE");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    kasumi::test::write_text(client_local_dir(a) / "file.txt",
                             "REMOTE-MODIFIED");
    const auto base_time = std::filesystem::file_time_type::clock::now();
    set_mtime(a, "file.txt", base_time + std::chrono::hours{2});
    ASSERT_TRUE(sync_succeeds(a));
    remove_file(b, "file.txt");
    ASSERT_TRUE(sync_succeeds(b, /*allow_empty_local=*/true));
    ASSERT_TRUE(sync_succeeds(a));

    expect_absent(a, "file.txt");
    expect_absent(b, "file.txt");
    expect_absent(a, "file.txt.kasumiconflict_local");
    expect_file(a, "file.txt.kasumiconflict_remote", "REMOTE-MODIFIED");
    expect_absent(b, "file.txt.kasumiconflict_local");
    expect_file(b, "file.txt.kasumiconflict_remote", "REMOTE-MODIFIED");
    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    expect_remote_absent(*observed_remote, "file.txt");

    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, RenameAndConcurrentEditPreserveAnExplicitConflict) {
    for (const bool publish_rename_first : {false, true}) {
        auto scenario = make_scenario();
        const auto [a, b] = make_client_pair(scenario);
        kasumi::test::write_text(client_local_dir(a) / "old.txt", "original");
        ASSERT_TRUE(sync_succeeds(a));
        ASSERT_TRUE(sync_succeeds(b));
        std::filesystem::rename(client_local_dir(a) / "old.txt",
                                client_local_dir(a) / "new.txt");
        kasumi::test::write_text(client_local_dir(b) / "old.txt",
                                 "offline edit");
        const auto& first = publish_rename_first ? a : b;
        const auto& second = publish_rename_first ? b : a;
        ASSERT_TRUE(sync_succeeds(first));
        ASSERT_TRUE(sync_succeeds(second));
        ASSERT_TRUE(sync_succeeds(first));
        for (const auto* client : {&a, &b}) {
            expect_absent(*client, "old.txt");
            expect_file(*client, "new.txt", "original");
            expect_file(*client,
                        publish_rename_first ? "old.txt.kasumiconflict_local"
                                             : "old.txt.kasumiconflict_remote",
                        "offline edit");
        }
        expect_converged_pair(scenario, a, b);
    }
}

#if !defined(_WIN32)
TEST(H3LocalSyncTest,
     NonportableNamesLeaveOtherFilesAndAcceptedContentSyncable) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto local = client_local_dir(a);
    kasumi::test::write_text(local / "folder/Case.txt", "accepted");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    kasumi::test::write_text(local / "folder/case.txt", "ambiguous");
    kasumi::test::write_text(local / "bad?name", "nonportable");
    kasumi::test::write_text(local / "normal.txt", "safe");
    const auto sync_report = execute_sync_completed(a);
    ASSERT_TRUE(sync_report) << sync_report.error();
    EXPECT_EQ(sync_report->skipped_local_paths,
              (std::vector<std::string>{
                  "bad?name", "folder/Case.txt", "folder/case.txt"}));
    ASSERT_TRUE(sync_succeeds(b));
    expect_file(b, "folder/Case.txt", "accepted");
    expect_file(b, "normal.txt", "safe");
    expect_absent(b, "folder/case.txt");
    expect_absent(b, "bad?name");
    expect_file(a, "folder/case.txt", "ambiguous");
    const auto again = execute_sync_completed(a);
    ASSERT_TRUE(again) << again.error();
    EXPECT_FALSE(again->published);
    EXPECT_EQ(again->skipped_local_paths, sync_report->skipped_local_paths);
}
#endif

TEST(H3LocalSyncTest, StaleClientCatchesUpAcrossMultipleGenerations) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "alpha.txt", "A1");
    kasumi::test::write_text(client_local_dir(a) / "old.txt", "old");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    kasumi::test::write_text(client_local_dir(a) / "alpha.txt", "A2");
    kasumi::test::write_text(client_local_dir(a) / "beta.txt", "B1");
    ASSERT_TRUE(sync_succeeds(a));
    kasumi::test::write_text(client_local_dir(a) / "alpha.txt", "A3");
    remove_file(a, "old.txt");
    ASSERT_TRUE(sync_succeeds(a));
    kasumi::test::write_text(client_local_dir(a) / "dir/gamma.txt", "G1");
    ASSERT_TRUE(sync_succeeds(a));

    ASSERT_TRUE(sync_succeeds(b));
    expect_file(b, "alpha.txt", "A3");
    expect_file(b, "beta.txt", "B1");
    expect_absent(b, "old.txt");
    expect_file(b, "dir/gamma.txt", "G1");
    expect_converged(scenario, {&a, &b});
    expect_fixed_point(scenario, b);
}

TEST(H3LocalSyncTest, ThreePersistentClientsConvergeBidirectionally) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto c = make_client(scenario, "c");

    kasumi::test::write_text(client_local_dir(a) / "base.txt", "base");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(c));

    kasumi::test::write_text(client_local_dir(b) / "from-b.txt", "B");
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(c));
    kasumi::test::write_text(client_local_dir(c) / "from-c.txt", "C");
    ASSERT_TRUE(sync_succeeds(c)); // C publishes the second change.
    ASSERT_TRUE(sync_succeeds(a)); // A fetches C's head.
    ASSERT_TRUE(sync_succeeds(b)); // B fetches C's head.

    expect_file(a, "from-b.txt", "B");
    expect_file(a, "from-c.txt", "C");
    expect_file(b, "from-c.txt", "C");
    expect_file(c, "from-b.txt", "B");
    expect_converged(scenario, {&a, &b, &c});
    expect_fixed_point(scenario, a);
}

TEST(H3LocalSyncTest, ConcurrentDirectoryDeletePreservesModifiedDescendant) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    kasumi::test::write_text(client_local_dir(a) / "docs/changed.txt",
                             "BASE-CHANGED");
    kasumi::test::write_text(client_local_dir(a) / "docs/obsolete.txt",
                             "BASE-OBSOLETE");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));

    kasumi::test::write_text(client_local_dir(a) / "docs/changed.txt",
                             "A-MODIFIED");
    ASSERT_TRUE(sync_succeeds(a));

    remove_file(b, "docs/changed.txt");
    remove_file(b, "docs/obsolete.txt");
    remove_directory(b, "docs");
    expect_absent(b, "docs");

    ASSERT_TRUE(sync_succeeds(b, /*allow_empty_local=*/true));

    expect_file(b, "docs/changed.txt", "A-MODIFIED");
    expect_absent(b, "docs/obsolete.txt");

    ASSERT_TRUE(sync_succeeds(a));

    expect_file(a, "docs/changed.txt", "A-MODIFIED");
    expect_file(b, "docs/changed.txt", "A-MODIFIED");
    expect_absent(a, "docs/obsolete.txt");
    expect_absent(b, "docs/obsolete.txt");

    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    const auto* changed_row =
        kasumi::find_row(observed_remote->effective_tree, "docs/changed.txt");
    ASSERT_NE(changed_row, nullptr);
    EXPECT_EQ(changed_row->hash, kasumi::hasher::hash_string("A-MODIFIED"));
    expect_remote_absent(*observed_remote, "docs/obsolete.txt");

    expect_converged_pair(scenario, a, b);
}

std::vector<std::pair<std::string, std::string>>
read_local_payloads(const Client& client) {
    std::vector<std::pair<std::string, std::string>> results;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(
             client_local_dir(client))) {
        if (entry.is_regular_file()) {
            const auto rel = std::filesystem::relative(
                entry.path(), client_local_dir(client));
            results.emplace_back(kasumi::platform::path::to_logical_utf8(rel),
                                 kasumi::test::read_text(entry.path()));
        }
    }
    std::ranges::sort(results);
    return results;
}

std::vector<std::string> payload_contents(
    const std::vector<std::pair<std::string, std::string>>& files) {
    std::vector<std::string> contents;
    for (const auto& [path, content] : files) {
        contents.push_back(content);
    }
    std::ranges::sort(contents);
    return contents;
}

TEST(H3LocalSyncTest, ThreeConcurrentModificationsPreserveAllVersions) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);
    const auto c = make_client(scenario, "c");

    // 1. Establish baseline
    kasumi::test::write_text(client_local_dir(a) / "file.txt", "BASE");
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(c));

    expect_file(a, "file.txt", "BASE");
    expect_file(b, "file.txt", "BASE");
    expect_file(c, "file.txt", "BASE");

    // 2. Create three genuinely concurrent modifications
    kasumi::test::write_text(client_local_dir(a) / "file.txt", "A-V2");
    kasumi::test::write_text(client_local_dir(b) / "file.txt", "B-V2");
    kasumi::test::write_text(client_local_dir(c) / "file.txt", "C-V2");

    const auto base_time = std::filesystem::file_time_type::clock::now();
    set_mtime(a, "file.txt", base_time + std::chrono::hours{1});
    set_mtime(b, "file.txt", base_time + std::chrono::hours{2});
    set_mtime(c, "file.txt", base_time + std::chrono::hours{3});

    // 3. First publication: sync A
    ASSERT_TRUE(sync_succeeds(a));

    // 4. First conflict reconciliation: sync B
    ASSERT_TRUE(sync_succeeds(b));

    const auto b_payloads_step4 = read_local_payloads(b);
    EXPECT_EQ(b_payloads_step4.size(), 2U);
    EXPECT_EQ(payload_contents(b_payloads_step4),
              (std::vector<std::string>{"A-V2", "B-V2"}));

    // 5. Third concurrent writer: sync C
    ASSERT_TRUE(sync_succeeds(c));

    const auto c_payloads_step5 = read_local_payloads(c);
    EXPECT_EQ(c_payloads_step5.size(), 3U);
    EXPECT_EQ(payload_contents(c_payloads_step5),
              (std::vector<std::string>{"A-V2", "B-V2", "C-V2"}));

    // 6. Convergence: sync A and B again until all three consume the final
    // state
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(c));
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(c));

    auto observed_remote = remote(scenario);

    // Required assertions on all clients
    const std::vector<std::string> expected_payloads{"A-V2", "B-V2", "C-V2"};
    for (const auto* client : {&a, &b, &c}) {
        const auto payloads = read_local_payloads(*client);
        ASSERT_EQ(payloads.size(), 3U)
            << "Client " << client_name(*client) << " does not have 3 payloads";
        EXPECT_EQ(payload_contents(payloads), expected_payloads);

        std::unordered_set<std::string> distinct_paths;
        for (const auto& [path, content] : payloads) {
            distinct_paths.insert(path);
            EXPECT_NE(content, "BASE");
        }
        EXPECT_EQ(distinct_paths.size(), 3U);
    }

    // Inspect effective remote tree
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    EXPECT_EQ(observed_remote->logical_heads.size(), 1U);

    std::vector<kasumi::Hash> remote_file_hashes;
    for (const auto& row : observed_remote->effective_tree.rows) {
        if (!row.is_directory) {
            remote_file_hashes.push_back(row.hash);
        }
    }
    std::ranges::sort(remote_file_hashes);

    std::vector<kasumi::Hash> expected_hashes{
        kasumi::hasher::hash_string("A-V2"),
        kasumi::hasher::hash_string("B-V2"),
        kasumi::hasher::hash_string("C-V2")};
    std::ranges::sort(expected_hashes);

    EXPECT_EQ(remote_file_hashes, expected_hashes);

    expect_converged(scenario, {&a, &b, &c});
    expect_fixed_point(scenario, a);
    expect_fixed_point(scenario, b);
    expect_fixed_point(scenario, c);
}

void verify_file_and_directory_branches_preserved(Scenario& scenario,
                                                  const Client& a,
                                                  const Client& b) {
    const std::vector<std::string> expected_contents{
        "CHILD-PAYLOAD", "DEEP-PAYLOAD", "FILE-PAYLOAD"};

    for (const auto* client : {&a, &b}) {
        const auto payloads = read_local_payloads(*client);
        ASSERT_EQ(payloads.size(), 3U) << "Client " << client_name(*client)
                                       << " does not have exactly 3 payloads";
        EXPECT_EQ(payload_contents(payloads), expected_contents);

        std::string file_path;
        std::string child_path;
        std::string deep_path;
        for (const auto& [path, content] : payloads) {
            if (content == "FILE-PAYLOAD")
                file_path = path;
            else if (content == "CHILD-PAYLOAD")
                child_path = path;
            else if (content == "DEEP-PAYLOAD")
                deep_path = path;
        }
        EXPECT_FALSE(file_path.empty());
        EXPECT_FALSE(child_path.empty());
        EXPECT_FALSE(deep_path.empty());

        // File and directory branches occupy non-overlapping logical paths
        EXPECT_NE(file_path, child_path);
        EXPECT_NE(file_path, deep_path);
        EXPECT_FALSE(child_path.starts_with(file_path + "/"));
        EXPECT_FALSE(deep_path.starts_with(file_path + "/"));

        // Ancestor/descendant consistency: child and deep must share parent
        // directory structure
        const auto child_parent =
            std::filesystem::path(child_path).parent_path().lexically_normal();
        const auto deep_parent = std::filesystem::path(deep_path)
                                     .parent_path()
                                     .parent_path()
                                     .lexically_normal();
        EXPECT_EQ(child_parent, deep_parent);
    }

    auto observed_remote = remote(scenario);
    ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
    EXPECT_EQ(observed_remote->logical_heads.size(), 1U);

    std::vector<kasumi::Hash> file_hashes;
    for (const auto& row : observed_remote->effective_tree.rows) {
        if (!row.is_directory) {
            file_hashes.push_back(row.hash);
        }
    }
    std::ranges::sort(file_hashes);
    std::vector<kasumi::Hash> expected_hashes{
        kasumi::hasher::hash_string("CHILD-PAYLOAD"),
        kasumi::hasher::hash_string("DEEP-PAYLOAD"),
        kasumi::hasher::hash_string("FILE-PAYLOAD")};
    std::ranges::sort(expected_hashes);
    EXPECT_EQ(file_hashes, expected_hashes);

    EXPECT_TRUE(kasumi::valid_snapshot(observed_remote->effective_tree, false));

    expect_converged_pair(scenario, a, b);
}

TEST(H3LocalSyncTest, ConcurrentFileDirectoryCreationPreservesBothBranches) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    // 1. Establish an empty shared baseline
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_absent(a, "node");
    expect_absent(b, "node");

    // 2. Diverge without further sync
    kasumi::test::write_text(client_local_dir(a) / "node", "FILE-PAYLOAD");

    make_directory(client_local_dir(b) / "node" / "nested");
    kasumi::test::write_text(client_local_dir(b) / "node" / "child.txt",
                             "CHILD-PAYLOAD");
    kasumi::test::write_text(
        client_local_dir(b) / "node" / "nested" / "deep.txt", "DEEP-PAYLOAD");

    // 3. Publish A
    ASSERT_TRUE(sync_succeeds(a));
    auto remote_after_a = remote(scenario);
    ASSERT_TRUE(remote_after_a.has_value()) << remote_after_a.error();
    const auto* remote_node =
        kasumi::find_row(remote_after_a->effective_tree, "node");
    ASSERT_NE(remote_node, nullptr);
    EXPECT_FALSE(remote_node->is_directory);
    EXPECT_EQ(remote_node->hash, kasumi::hasher::hash_string("FILE-PAYLOAD"));

    const auto stored_b_before = state(b);
    ASSERT_TRUE(stored_b_before.has_value());

    // 4. Reconcile B
    const auto sync_b_result = sync(b);
    if (!sync_b_result) {
        // Verify conservative failure properties:
        // - A's published FILE-PAYLOAD remains remotely reachable
        auto observed_remote = remote(scenario);
        ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
        const auto* published_node =
            kasumi::find_row(observed_remote->effective_tree, "node");
        ASSERT_NE(published_node, nullptr);
        EXPECT_FALSE(published_node->is_directory);
        EXPECT_EQ(published_node->hash,
                  kasumi::hasher::hash_string("FILE-PAYLOAD"));

        // - B's local directory subtree remains intact
        expect_file(b, "node/child.txt", "CHILD-PAYLOAD");
        expect_file(b, "node/nested/deep.txt", "DEEP-PAYLOAD");

        // - No new remote commit/head was published from B
        EXPECT_EQ(observed_remote->logical_heads.size(), 1U);
        EXPECT_EQ(observed_remote->logical_heads.front(),
                  remote_after_a->logical_heads.front());

        // - B's accepted StoredState was not advanced
        const auto stored_b_after = state(b);
        ASSERT_TRUE(stored_b_after.has_value());
        if (stored_b_before->has_value()) {
            ASSERT_TRUE(stored_b_after->has_value());
            EXPECT_EQ((*stored_b_after)->commit_id,
                      (*stored_b_before)->commit_id);
            EXPECT_EQ((*stored_b_after)->height, (*stored_b_before)->height);
        }
    }

    ASSERT_TRUE(sync_b_result.has_value())
        << "sync(b) failed: " << (sync_b_result ? "" : sync_b_result.error());

    // 5. Consume on A and verify convergence
    ASSERT_TRUE(sync_succeeds(a));
    verify_file_and_directory_branches_preserved(scenario, a, b);

    const auto conflicts = kasumi::application::list_local_conflicts(
        client_environment(b), client_name(b));
    ASSERT_TRUE(conflicts) << conflicts.error().detail;
    ASSERT_EQ(conflicts->groups.size(), 1U);
    const auto& group = conflicts->groups.front();
    ASSERT_EQ(group.canonical_path, "node");
    ASSERT_TRUE(group.canonical_is_directory);
    ASSERT_EQ(group.artifacts.size(), 1U);
    const auto resolved = kasumi::application::resolve_local_conflict(
        client_environment(b),
        {.profile_name = client_name(b),
         .canonical_path = group.canonical_path,
         .choice = kasumi::application::ConflictResolutionChoice::KeepArtifact,
         .artifact_selector = group.artifacts.front().path});
    ASSERT_TRUE(resolved) << resolved.error().detail;
    ASSERT_TRUE(resolved->recovery_directory);
    const auto saved =
        client_local_dir(b) / *resolved->recovery_directory / "node";
    EXPECT_EQ(kasumi::test::read_text(saved / "child.txt"), "CHILD-PAYLOAD");
    EXPECT_EQ(kasumi::test::read_text(saved / "nested/deep.txt"),
              "DEEP-PAYLOAD");
    expect_file(b, "node", "FILE-PAYLOAD");
    ASSERT_TRUE(sync_succeeds(b));
    ASSERT_TRUE(sync_succeeds(a));
    expect_file(a, "node", "FILE-PAYLOAD");
    expect_file(b, "node", "FILE-PAYLOAD");
    EXPECT_TRUE(std::filesystem::is_directory(saved));
}

TEST(H3LocalSyncTest, ConcurrentDirectoryFileCreationPreservesBothBranches) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    // 1. Establish an empty shared baseline
    ASSERT_TRUE(sync_succeeds(a));
    ASSERT_TRUE(sync_succeeds(b));
    expect_absent(a, "node");
    expect_absent(b, "node");

    // 2. Diverge: A creates directory subtree, B creates regular file
    make_directory(client_local_dir(a) / "node" / "nested");
    kasumi::test::write_text(client_local_dir(a) / "node" / "child.txt",
                             "CHILD-PAYLOAD");
    kasumi::test::write_text(
        client_local_dir(a) / "node" / "nested" / "deep.txt", "DEEP-PAYLOAD");

    kasumi::test::write_text(client_local_dir(b) / "node", "FILE-PAYLOAD");

    // 3. Publish A (directory subtree)
    ASSERT_TRUE(sync_succeeds(a));
    auto remote_after_a = remote(scenario);
    ASSERT_TRUE(remote_after_a.has_value()) << remote_after_a.error();
    const auto* remote_node =
        kasumi::find_row(remote_after_a->effective_tree, "node");
    ASSERT_NE(remote_node, nullptr);
    EXPECT_TRUE(remote_node->is_directory);
    expect_remote_present(*remote_after_a, "node/child.txt");
    expect_remote_present(*remote_after_a, "node/nested/deep.txt");

    const auto stored_b_before = state(b);
    ASSERT_TRUE(stored_b_before.has_value());

    // 4. Reconcile B (regular file)
    const auto sync_b_result = sync(b);
    if (!sync_b_result) {
        // Verify conservative failure properties:
        // - A's published directory subtree remains remotely reachable
        auto observed_remote = remote(scenario);
        ASSERT_TRUE(observed_remote.has_value()) << observed_remote.error();
        const auto* published_node =
            kasumi::find_row(observed_remote->effective_tree, "node");
        ASSERT_NE(published_node, nullptr);
        EXPECT_TRUE(published_node->is_directory);
        expect_remote_present(*observed_remote, "node/child.txt");
        expect_remote_present(*observed_remote, "node/nested/deep.txt");

        // - B's local file remains intact
        expect_file(b, "node", "FILE-PAYLOAD");

        // - No new remote commit/head was published from B
        EXPECT_EQ(observed_remote->logical_heads.size(), 1U);
        EXPECT_EQ(observed_remote->logical_heads.front(),
                  remote_after_a->logical_heads.front());

        // - B's accepted StoredState was not advanced
        const auto stored_b_after = state(b);
        ASSERT_TRUE(stored_b_after.has_value());
        if (stored_b_before->has_value()) {
            ASSERT_TRUE(stored_b_after->has_value());
            EXPECT_EQ((*stored_b_after)->commit_id,
                      (*stored_b_before)->commit_id);
            EXPECT_EQ((*stored_b_after)->height, (*stored_b_before)->height);
        }
    }

    ASSERT_TRUE(sync_b_result.has_value())
        << "sync(b) failed: " << (sync_b_result ? "" : sync_b_result.error());

    // 5. Consume on A and verify convergence
    ASSERT_TRUE(sync_succeeds(a));
    verify_file_and_directory_branches_preserved(scenario, a, b);
}

TEST(H3LocalSyncTest,
     UploadVerificationLocalBackendCoversWorkloadAndSecondClientRestore) {
    auto scenario = make_scenario();
    const auto [a, b] = make_client_pair(scenario);

    const auto make_bytes = [](std::size_t size, std::uint32_t seed) {
        std::string bytes(size, '\0');
        std::uint32_t state = seed;
        for (std::size_t i = 0; i < size; ++i) {
            state = state * 1664525U + 1013904223U;
            bytes[i] = static_cast<char>((state >> 24) & 0xFFU);
        }
        return bytes;
    };
    const auto expect_no_verify_temps = [](const std::filesystem::path& root) {
        std::error_code ec;
        for (std::filesystem::recursive_directory_iterator it(root, ec), end;
             it != end && !ec;
             it.increment(ec)) {
            const auto name = it->path().filename().string();
            EXPECT_EQ(name.find(".upload.verify.plain"), std::string::npos)
                << it->path();
            EXPECT_EQ(name.find(".upload.verify.enc"), std::string::npos)
                << it->path();
        }
        ASSERT_FALSE(ec) << ec.message();
    };

    for (std::size_t i = 0; i < 6; ++i) {
        kasumi::test::write_text(
            client_local_dir(a) / ("small-" + std::to_string(i) + ".bin"),
            make_bytes(16U * 1024U, 100U + static_cast<std::uint32_t>(i)));
    }
    kasumi::test::write_text(client_local_dir(a) / "loose-0.bin",
                             make_bytes(300U * 1024U, 200U));
    kasumi::test::write_text(client_local_dir(a) / "loose-1.bin",
                             make_bytes(300U * 1024U, 201U));
    auto large_bytes = make_bytes(9U * 1024U * 1024U, 300U);
    kasumi::test::write_text(client_local_dir(a) / "large.bin", large_bytes);

    const auto first = execute_sync_completed(a);
    ASSERT_TRUE(first.has_value()) << first.error();
    EXPECT_TRUE(first->published);
    EXPECT_EQ(first->uploaded, 9U);
    EXPECT_GE(first->physical_objects_uploaded, 4U);
    EXPECT_EQ(first->upload_verified_filesystem,
              first->physical_objects_uploaded);
    EXPECT_EQ(first->upload_verified_remote_checksum, 0U);
    EXPECT_EQ(first->upload_verified_readback, 0U);
    EXPECT_GT(first->wire_upload_bytes, 0U);
    EXPECT_EQ(first->upload_verification_readback_bytes,
              first->wire_upload_bytes);
    EXPECT_EQ(first->wire_download_bytes, 0U);
    ASSERT_NO_FATAL_FAILURE(
        expect_no_verify_temps(client_environment(a).app_data_dir));

    kasumi::test::write_text(client_local_dir(a) / "small-0.bin",
                             make_bytes(16U * 1024U, 999U));
    kasumi::test::write_text(client_local_dir(a) / "loose-0.bin",
                             make_bytes(300U * 1024U, 1000U));
    for (std::size_t i = large_bytes.size() - 64U; i < large_bytes.size();
         ++i) {
        large_bytes[i] = static_cast<char>(
            static_cast<unsigned char>(large_bytes[i]) ^ 0x5AU);
    }
    kasumi::test::write_text(client_local_dir(a) / "large.bin", large_bytes);
    for (std::size_t i = 0; i < 4; ++i) {
        kasumi::test::write_text(
            client_local_dir(a) / ("extra-" + std::to_string(i) + ".bin"),
            make_bytes(4U * 1024U, 400U + static_cast<std::uint32_t>(i)));
    }

    const auto second = execute_sync_completed(a);
    ASSERT_TRUE(second.has_value()) << second.error();
    EXPECT_TRUE(second->published);
    EXPECT_GT(second->physical_objects_uploaded, 0U);
    EXPECT_EQ(second->upload_verified_filesystem,
              second->physical_objects_uploaded);
    EXPECT_EQ(second->upload_verified_remote_checksum, 0U);
    EXPECT_EQ(second->upload_verified_readback, 0U);
    EXPECT_EQ(second->upload_verification_readback_bytes,
              second->wire_upload_bytes);
    EXPECT_EQ(second->wire_download_bytes, 0U);

    const auto noop = execute_sync_completed(a);
    ASSERT_TRUE(noop.has_value()) << noop.error();
    EXPECT_FALSE(noop->published);
    EXPECT_EQ(noop->uploaded, 0U);
    EXPECT_EQ(noop->physical_objects_uploaded, 0U);
    EXPECT_EQ(noop->upload_verified_filesystem, 0U);
    EXPECT_EQ(noop->upload_verified_remote_checksum, 0U);
    EXPECT_EQ(noop->upload_verified_readback, 0U);
    EXPECT_EQ(noop->upload_verification_readback_bytes, 0U);
    EXPECT_EQ(noop->wire_download_bytes, 0U);

    const auto restored = execute_sync_completed(b);
    ASSERT_TRUE(restored.has_value()) << restored.error();
    EXPECT_EQ(restored->downloaded, 13U);
    EXPECT_EQ(kasumi::test::snapshot_tree(client_local_dir(b)),
              kasumi::test::snapshot_tree(client_local_dir(a)));
    EXPECT_EQ(kasumi::test::read_text(client_local_dir(b) / "large.bin"),
              large_bytes);

    const auto fsck =
        kasumi::application::execute({Request{Operation::Fsck, client_name(b)},
                                      Credentials{NoCredentials{}},
                                      client_environment(b)});
    ASSERT_TRUE(fsck.has_value()) << fsck.error().detail;
    expect_converged_pair(scenario, a, b);
}

} // namespace
