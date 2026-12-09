#ifndef KASUMI_APPLICATION_SYNC_JOURNAL_FAULT_TEST_HPP
#define KASUMI_APPLICATION_SYNC_JOURNAL_FAULT_TEST_HPP

#include "core/transaction/types.hpp"

#include <string_view>

#ifdef KASUMI_JOURNAL_FAULT_TESTS
#include <cstdio>
#include <cstdlib>
#endif

namespace kasumi::application::sync::journal_fault_test {

// These hooks exist only in the explicitly opted-in fault-test build.
inline void hit(std::string_view point) {
#ifdef KASUMI_JOURNAL_FAULT_TESTS
    const auto* crash = std::getenv("KASUMI_TEST_JOURNAL_CRASH");
    if (crash && point == crash) {
        std::fprintf(stderr,
                     "KASUMI_TEST_CRASH point=%.*s\n",
                     static_cast<int>(point.size()),
                     point.data());
        std::fflush(stderr);
        std::_Exit(86);
    }
#else
    (void)point;
#endif
}

inline bool cleanup_fail(std::string_view point) {
#ifdef KASUMI_JOURNAL_FAULT_TESTS
    const auto* failure = std::getenv("KASUMI_TEST_JOURNAL_FAIL");
    return failure && point == failure;
#else
    (void)point;
    return false;
#endif
}

inline bool fail(std::string_view point, const transaction::Record& record) {
    return record.phase == transaction::Phase::FilesStaged &&
           cleanup_fail(point);
}

} // namespace kasumi::application::sync::journal_fault_test

#endif
