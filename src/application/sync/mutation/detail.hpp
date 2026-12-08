#ifndef KASUMI_APPLICATION_SYNC_MUTATION_DETAIL_HPP
#define KASUMI_APPLICATION_SYNC_MUTATION_DETAIL_HPP

#include "application/local_roots.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "core/transaction/types.hpp"
#include "crypto/file_crypto.hpp"
#include "platform/private_storage.hpp"
#include "platform/workspace.hpp"
#include "transport/transport.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::sync::mutation::detail {

using ::kasumi::Action;
using ::kasumi::Operation;

// Creates a mutation failure with operation context.
MutationError make_error(MutationErrorCode code,
                         std::string detail,
                         const std::filesystem::path& path,
                         std::size_t operation_index);

// Removes a temporary file without propagating failures.
void remove_temporary_file(const std::filesystem::path& path) noexcept;

// Constructs the deterministic, transaction-namespaced rollback candidate.
std::filesystem::path
rollback_candidate_path(const std::filesystem::path& destination,
                        std::string_view transaction_id,
                        std::size_t operation_index);

// Computes cryptographic hash of a file and formats as hex string.
std::expected<std::string, MutationError>
file_hash(const std::filesystem::path& path, std::size_t operation_index);

// Synchronizes a file or its parent directory to durable storage.
std::expected<void, MutationError>
sync_file_checked(const std::filesystem::path& path,
                  std::size_t operation_index);
std::expected<void, MutationError>
sync_parent_checked(const std::filesystem::path& path,
                    std::size_t operation_index);

// Reads path status and contextualizes any failure.
std::expected<std::filesystem::file_status, MutationError>
read_status(const std::filesystem::path& path, std::size_t operation_index);

// Indicates that the file status represents a missing path.
bool missing(std::filesystem::file_status status) noexcept;

std::expected<void, MutationError>
validate_operation_metadata(const Operation& operation,
                            std::size_t operation_index);

std::expected<void, MutationError>
require_regular_file(const std::filesystem::path& path,
                     MutationErrorCode invalid_code,
                     std::string_view invalid_message,
                     std::size_t operation_index);

bool identity_matches(const platform::private_storage::FileIdentity& actual,
                      const kasumi::PhysicalFileIdentity& expected) noexcept;

std::expected<std::string, MutationError> verify_file_size_and_hash(
    const std::filesystem::path& path,
    std::uint64_t expected_size,
    std::string_view expected_hash,
    bool check_size,
    std::string_view size_message,
    std::string_view hash_message,
    std::size_t operation_index,
    MutationErrorCode mismatch_code = MutationErrorCode::IntegrityMismatch);

std::expected<void, MutationError>
verify_disposable_source(const std::filesystem::path& path,
                         const Operation& operation,
                         std::size_t operation_index,
                         std::string_view changed_message);

// Checks progress and workspace/backup structure without reading content.
MutationResult
validate_prepared_operation(const Operation& operation,
                            std::size_t operation_index,
                            const std::filesystem::path& destination,
                            const platform::Workspace& workspace,
                            const transaction::OperationProgress& progress);

// Checks backup integrity and current authority before a download/delete
// effect.
MutationResult validate_prepared_destination(
    const Operation& operation,
    std::size_t operation_index,
    const std::filesystem::path& destination,
    const platform::Workspace& workspace,
    const transaction::OperationProgress& progress,
    const DestinationPrecondition* condition = nullptr);

// Indexes path transitions once; unrelated operations have no predecessor.
std::vector<std::size_t>
destination_dependencies(std::span<const Operation> operations);

// Derives execution authority only from an earlier, confirmed original rename.
std::expected<std::optional<DestinationPrecondition>, MutationError>
effective_destination(const transaction::Record& record,
                      std::size_t index,
                      std::span<const std::size_t> dependencies);

MutationResult
validate_prepared_rename(const Operation& operation,
                         std::size_t index,
                         const std::filesystem::path& source,
                         const std::filesystem::path& destination,
                         const platform::Workspace& workspace,
                         const transaction::OperationProgress& progress);

std::filesystem::path
download_candidate_path(const std::filesystem::path& destination,
                        const platform::Workspace& workspace,
                        std::size_t operation_index);

// Removes a residual transaction-owned download candidate if present; fails
// closed on non-regular entries or links.
MutationResult
remove_download_candidate_if_present(const std::filesystem::path& destination,
                                     const platform::Workspace& workspace,
                                     std::size_t operation_index);

std::filesystem::path
copy_candidate_path(const std::filesystem::path& destination,
                    const platform::Workspace& workspace,
                    std::size_t operation_index);

// Resolves a relative path without allowing escape from the root.
std::expected<std::filesystem::path, MutationError>
resolve_local_path(const LocalRoots& local_root,
                   const std::filesystem::path& relative,
                   std::size_t operation_index,
                   std::span<const Operation> plan_operations = {});

MutationResult validate_staged_digest(const std::filesystem::path& path,
                                      const crypto::physical::Digest& digest,
                                      std::size_t operation_index);

std::expected<crypto::physical::Digest, MutationError>
select_upload_reference(transport::Transport& storage,
                        const std::filesystem::path& staged,
                        const crypto::physical::Digest& original,
                        std::size_t operation_index);

// Verifies the integrity of a newly uploaded object via physical hash,
// ciphertext SHA-256 readback, or authenticated get/decrypt.
std::expected<void, MutationError> verify_uploaded_content_object(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    std::string_view identifier,
    std::string_view plaintext_hash,
    std::uint64_t expected_size,
    const platform::Workspace& workspace,
    std::size_t operation_index,
    const crypto::physical::Digest& ciphertext_digest,
    crypto::FilePurpose purpose = crypto::FilePurpose::LooseFile,
    std::optional<std::size_t> scratch_slot = std::nullopt,
    std::optional<crypto::physical::Digest> readback_sha256 = std::nullopt);

struct PreparedUploadCiphertext {
    std::uint64_t plaintext_size = 0;
    crypto::physical::Digest ciphertext_digest;
};

std::expected<PreparedUploadCiphertext, MutationError>
prepare_upload_ciphertext(const transaction::Operation& operation,
                          std::size_t operation_index,
                          const std::filesystem::path& local_root,
                          const std::filesystem::path& destination,
                          std::span<const std::uint8_t, crypto::KEY_SIZE> key);

// Records the unique FileIdentity of an installed or staging local copy.
std::expected<void, MutationError> record_copy_installed_identity(
    const platform::Workspace& workspace,
    std::size_t operation_index,
    const platform::private_storage::FileIdentity& identity);

// Reads the recorded FileIdentity of an installed local copy.
std::expected<std::optional<platform::private_storage::FileIdentity>,
              MutationError>
read_copy_installed_identity(const platform::Workspace& workspace,
                             std::size_t operation_index);

// Clears the recorded FileIdentity for an operation.
std::expected<void, MutationError>
clear_copy_installed_identity(const platform::Workspace& workspace,
                              std::size_t operation_index);

} // namespace kasumi::application::sync::mutation::detail

#endif
