#include "platform/system_tray.hpp"

#include "platform/private_storage.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace kasumi::platform {
namespace {

bool has_graphical_session() noexcept {
    for (const char* var : {"WAYLAND_DISPLAY", "DISPLAY"}) {
        if (const char* val = std::getenv(var); val != nullptr && *val != '\0') {
            return true;
        }
    }
    return false;
}

bool has_session_dbus() noexcept {
    if (const char* env = std::getenv("DBUS_SESSION_BUS_ADDRESS");
        env != nullptr && *env != '\0') {
        return true;
    }
    if (const char* xdg = std::getenv("XDG_RUNTIME_DIR");
        xdg != nullptr && *xdg != '\0') {
        const std::string bus = std::string{xdg} + "/bus";
        return ::access(bus.c_str(), R_OK | W_OK) == 0;
    }
    return false;
}

template <typename Fn>
bool load_symbol(void* handle, const char* name, Fn& out) noexcept {
    void* sym = dlsym(handle, name);
    if (sym == nullptr) {
        return false;
    }
    static_assert(sizeof(out) == sizeof(sym));
    std::memcpy(&out, &sym, sizeof(out));
    return true;
}

struct DbusApi {
    using dbus_bool_t = std::uint32_t;
    using dbus_int32_t = std::int32_t;
    using dbus_uint32_t = std::uint32_t;

    struct DBusConnection;
    struct DBusMessage;
    struct DBusPendingCall;

    struct DBusError {
        const char* name;
        const char* message;
        unsigned int dummy1 : 1;
        unsigned int dummy2 : 1;
        unsigned int dummy3 : 1;
        unsigned int dummy4 : 1;
        unsigned int dummy5 : 1;
        void* padding1;
    };

    struct alignas(void*) DBusMessageIter {
        unsigned char opaque[16 * sizeof(void*)];
    };

    using UnregisterFn = void (*)(DBusConnection*, void*);
    using MessageFn = int (*)(DBusConnection*, DBusMessage*, void*);

    struct DBusObjectPathVTable {
        UnregisterFn unregister_function;
        MessageFn message_function;
        void (*pad1)(void*);
        void (*pad2)(void*);
        void (*pad3)(void*);
        void (*pad4)(void*);
    };

    static constexpr int kBusSession = 0;
    static constexpr int kHandlerHandled = 0;
    static constexpr int kHandlerNotYetHandled = 1;
    static constexpr int kMessageMethodReturn = 2;
    static constexpr int kNameFlagDoNotQueue = 0x4;
    static constexpr int kRequestNameReplyPrimaryOwner = 1;
    static constexpr int kRequestNameReplyAlreadyOwner = 4;

    static constexpr int kTypeInvalid = '\0';
    static constexpr int kTypeBoolean = 'b';
    static constexpr int kTypeInt32 = 'i';
    static constexpr int kTypeUint32 = 'u';
    static constexpr int kTypeString = 's';
    static constexpr int kTypeObjectPath = 'o';
    static constexpr int kTypeArray = 'a';
    static constexpr int kTypeVariant = 'v';
    static constexpr int kTypeStruct = 'r';
    static constexpr int kTypeDictEntry = 'e';

    using ThreadsInitFn = dbus_bool_t (*)();
    using ErrorInitFn = void (*)(DBusError*);
    using ErrorFreeFn = void (*)(DBusError*);
    using ErrorIsSetFn = dbus_bool_t (*)(const DBusError*);
    using BusGetPrivateFn = DBusConnection* (*)(int, DBusError*);
    using BusRequestNameFn = int (*)(DBusConnection*,
                                     const char*,
                                     unsigned int,
                                     DBusError*);
    using BusAddMatchFn = void (*)(DBusConnection*, const char*, DBusError*);
    using ConnCloseFn = void (*)(DBusConnection*);
    using ConnUnrefFn = void (*)(DBusConnection*);
    using ConnSetExitFn = void (*)(DBusConnection*, dbus_bool_t);
    using ConnRegisterObjFn = dbus_bool_t (*)(
        DBusConnection*, const char*, const DBusObjectPathVTable*, void*);
    using ConnUnregisterObjFn = dbus_bool_t (*)(DBusConnection*, const char*);
    using ConnAddFilterFn = dbus_bool_t (*)(
        DBusConnection*, MessageFn, void*, void (*)(void*));
    using ConnRemoveFilterFn = void (*)(DBusConnection*, MessageFn, void*);
    using ConnSendFn = dbus_bool_t (*)(
        DBusConnection*, DBusMessage*, dbus_uint32_t*);
    using ConnSendReplyBlockingFn = DBusMessage* (*)(DBusConnection*,
                                                     DBusMessage*,
                                                     int,
                                                     DBusError*);
    using ConnSendReplyFn = dbus_bool_t (*)(DBusConnection*,
                                            DBusMessage*,
                                            DBusPendingCall**,
                                            int);
    using PendingCancelFn = void (*)(DBusPendingCall*);
    using PendingUnrefFn = void (*)(DBusPendingCall*);
    using PendingCompletedFn = dbus_bool_t (*)(DBusPendingCall*);
    using PendingStealReplyFn = DBusMessage* (*)(DBusPendingCall*);
    using ConnFlushFn = void (*)(DBusConnection*);
    using ConnRwDispatchFn = dbus_bool_t (*)(DBusConnection*, int);
    using MsgNewCallFn = DBusMessage* (*)(
        const char*, const char*, const char*, const char*);
    using MsgNewReturnFn = DBusMessage* (*)(DBusMessage*);
    using MsgNewErrorFn = DBusMessage* (*)(
        DBusMessage*, const char*, const char*);
    using MsgNewSignalFn = DBusMessage* (*)(
        const char*, const char*, const char*);
    using MsgUnrefFn = void (*)(DBusMessage*);
    using MsgGetTypeFn = int (*)(DBusMessage*);
    using MsgIsMethodCallFn = dbus_bool_t (*)(
        DBusMessage*, const char*, const char*);
    using MsgIsSignalFn = dbus_bool_t (*)(
        DBusMessage*, const char*, const char*);
    using MsgGetArgsFn = dbus_bool_t (*)(
        DBusMessage*, DBusError*, int, ...);
    using MsgAppendArgsFn = dbus_bool_t (*)(DBusMessage*, int, ...);
    using MsgIterInitFn = dbus_bool_t (*)(DBusMessage*, DBusMessageIter*);
    using MsgIterGetArgTypeFn = int (*)(DBusMessageIter*);
    using MsgIterNextFn = dbus_bool_t (*)(DBusMessageIter*);
    using MsgIterGetBasicFn = void (*)(DBusMessageIter*, void*);
    using MsgIterRecurseFn = void (*)(DBusMessageIter*, DBusMessageIter*);
    using MsgIterInitAppendFn = void (*)(DBusMessage*, DBusMessageIter*);
    using MsgIterAppendBasicFn = dbus_bool_t (*)(
        DBusMessageIter*, int, const void*);
    using MsgIterOpenContFn = dbus_bool_t (*)(
        DBusMessageIter*, int, const char*, DBusMessageIter*);
    using MsgIterCloseContFn = dbus_bool_t (*)(
        DBusMessageIter*, DBusMessageIter*);

    ThreadsInitFn threads_init_default = nullptr;
    ErrorInitFn error_init = nullptr;
    ErrorFreeFn error_free = nullptr;
    ErrorIsSetFn error_is_set = nullptr;
    BusGetPrivateFn bus_get_private = nullptr;
    BusRequestNameFn bus_request_name = nullptr;
    BusAddMatchFn bus_add_match = nullptr;
    ConnCloseFn conn_close = nullptr;
    ConnUnrefFn conn_unref = nullptr;
    ConnSetExitFn conn_set_exit_on_disconnect = nullptr;
    ConnRegisterObjFn conn_register_object_path = nullptr;
    ConnUnregisterObjFn conn_unregister_object_path = nullptr;
    ConnAddFilterFn conn_add_filter = nullptr;
    ConnRemoveFilterFn conn_remove_filter = nullptr;
    ConnSendFn conn_send = nullptr;
    ConnSendReplyBlockingFn conn_send_with_reply_and_block = nullptr;
    ConnSendReplyFn conn_send_with_reply = nullptr;
    PendingCancelFn pending_cancel = nullptr;
    PendingUnrefFn pending_unref = nullptr;
    PendingCompletedFn pending_get_completed = nullptr;
    PendingStealReplyFn pending_steal_reply = nullptr;
    ConnFlushFn conn_flush = nullptr;
    ConnRwDispatchFn conn_read_write_dispatch = nullptr;
    MsgNewCallFn msg_new_method_call = nullptr;
    MsgNewReturnFn msg_new_method_return = nullptr;
    MsgNewErrorFn msg_new_error = nullptr;
    MsgNewSignalFn msg_new_signal = nullptr;
    MsgUnrefFn msg_unref = nullptr;
    MsgGetTypeFn msg_get_type = nullptr;
    MsgIsMethodCallFn msg_is_method_call = nullptr;
    MsgIsSignalFn msg_is_signal = nullptr;
    MsgGetArgsFn msg_get_args = nullptr;
    MsgAppendArgsFn msg_append_args = nullptr;
    MsgIterInitFn msg_iter_init = nullptr;
    MsgIterGetArgTypeFn msg_iter_get_arg_type = nullptr;
    MsgIterNextFn msg_iter_next = nullptr;
    MsgIterGetBasicFn msg_iter_get_basic = nullptr;
    MsgIterRecurseFn msg_iter_recurse = nullptr;
    MsgIterInitAppendFn msg_iter_init_append = nullptr;
    MsgIterAppendBasicFn msg_iter_append_basic = nullptr;
    MsgIterOpenContFn msg_iter_open_container = nullptr;
    MsgIterCloseContFn msg_iter_close_container = nullptr;
    bool loaded = false;
};

const DbusApi& dbus_api() noexcept {
    static DbusApi api = []() {
        DbusApi out;
        void* handle = dlopen("libdbus-1.so.3", RTLD_LAZY | RTLD_LOCAL);
        if (handle == nullptr) {
            return out;
        }
        out.loaded =
            load_symbol(handle,
                        "dbus_threads_init_default",
                        out.threads_init_default) &&
            load_symbol(handle, "dbus_error_init", out.error_init) &&
            load_symbol(handle, "dbus_error_free", out.error_free) &&
            load_symbol(handle, "dbus_error_is_set", out.error_is_set) &&
            load_symbol(handle, "dbus_bus_get_private", out.bus_get_private) &&
            load_symbol(
                handle, "dbus_bus_request_name", out.bus_request_name) &&
            load_symbol(handle, "dbus_bus_add_match", out.bus_add_match) &&
            load_symbol(handle, "dbus_connection_close", out.conn_close) &&
            load_symbol(handle, "dbus_connection_unref", out.conn_unref) &&
            load_symbol(handle,
                        "dbus_connection_set_exit_on_disconnect",
                        out.conn_set_exit_on_disconnect) &&
            load_symbol(handle,
                        "dbus_connection_register_object_path",
                        out.conn_register_object_path) &&
            load_symbol(handle,
                        "dbus_connection_unregister_object_path",
                        out.conn_unregister_object_path) &&
            load_symbol(
                handle, "dbus_connection_add_filter", out.conn_add_filter) &&
            load_symbol(handle,
                        "dbus_connection_remove_filter",
                        out.conn_remove_filter) &&
            load_symbol(handle, "dbus_connection_send", out.conn_send) &&
            load_symbol(handle,
                        "dbus_connection_send_with_reply_and_block",
                        out.conn_send_with_reply_and_block) &&
            load_symbol(handle,
                        "dbus_connection_send_with_reply",
                        out.conn_send_with_reply) &&
            load_symbol(
                handle, "dbus_pending_call_cancel", out.pending_cancel) &&
            load_symbol(handle, "dbus_pending_call_unref", out.pending_unref) &&
            load_symbol(handle,
                        "dbus_pending_call_get_completed",
                        out.pending_get_completed) &&
            load_symbol(handle,
                        "dbus_pending_call_steal_reply",
                        out.pending_steal_reply) &&
            load_symbol(handle, "dbus_connection_flush", out.conn_flush) &&
            load_symbol(handle,
                        "dbus_connection_read_write_dispatch",
                        out.conn_read_write_dispatch) &&
            load_symbol(handle,
                        "dbus_message_new_method_call",
                        out.msg_new_method_call) &&
            load_symbol(handle,
                        "dbus_message_new_method_return",
                        out.msg_new_method_return) &&
            load_symbol(handle, "dbus_message_new_error", out.msg_new_error) &&
            load_symbol(
                handle, "dbus_message_new_signal", out.msg_new_signal) &&
            load_symbol(handle, "dbus_message_unref", out.msg_unref) &&
            load_symbol(handle, "dbus_message_get_type", out.msg_get_type) &&
            load_symbol(handle,
                        "dbus_message_is_method_call",
                        out.msg_is_method_call) &&
            load_symbol(handle, "dbus_message_is_signal", out.msg_is_signal) &&
            load_symbol(handle, "dbus_message_get_args", out.msg_get_args) &&
            load_symbol(
                handle, "dbus_message_append_args", out.msg_append_args) &&
            load_symbol(handle, "dbus_message_iter_init", out.msg_iter_init) &&
            load_symbol(handle,
                        "dbus_message_iter_get_arg_type",
                        out.msg_iter_get_arg_type) &&
            load_symbol(handle, "dbus_message_iter_next", out.msg_iter_next) &&
            load_symbol(handle,
                        "dbus_message_iter_get_basic",
                        out.msg_iter_get_basic) &&
            load_symbol(
                handle, "dbus_message_iter_recurse", out.msg_iter_recurse) &&
            load_symbol(handle,
                        "dbus_message_iter_init_append",
                        out.msg_iter_init_append) &&
            load_symbol(handle,
                        "dbus_message_iter_append_basic",
                        out.msg_iter_append_basic) &&
            load_symbol(handle,
                        "dbus_message_iter_open_container",
                        out.msg_iter_open_container) &&
            load_symbol(handle,
                        "dbus_message_iter_close_container",
                        out.msg_iter_close_container);
        return out;
    }();
    return api;
}

enum MenuId : std::int32_t {
    kMenuAutostart = 1,
    kMenuSep1 = 2,
    kMenuStart = 3,
    kMenuStop = 4,
    kMenuSep2 = 5,
    kMenuOpenWeb = 6,
    kMenuOpenConfig = 7,
    kMenuShowLogs = 8,
    kMenuSep3 = 9,
    kMenuExit = 10,
};

constexpr const char* kSniWatcherService = "org.kde.StatusNotifierWatcher";
constexpr const char* kSniWatcherPath = "/StatusNotifierWatcher";
constexpr const char* kSniWatcherInterface = "org.kde.StatusNotifierWatcher";
constexpr const char* kSniInterface = "org.kde.StatusNotifierItem";
constexpr const char* kDbusMenuInterface = "com.canonical.dbusmenu";
constexpr const char* kPropsInterface = "org.freedesktop.DBus.Properties";
constexpr const char* kIntrospectInterface =
    "org.freedesktop.DBus.Introspectable";

constexpr const char* kSniIntrospectionXml = R"xml(<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" name="xml_data" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" name="interface_name" direction="in"/><arg type="s" name="property_name" direction="in"/><arg type="v" name="value" direction="out"/></method>
    <method name="GetAll"><arg type="s" name="interface_name" direction="in"/><arg type="a{sv}" name="properties" direction="out"/></method>
  </interface>
  <interface name="org.kde.StatusNotifierItem">
    <method name="Activate"><arg type="i" name="x" direction="in"/><arg type="i" name="y" direction="in"/></method>
    <method name="SecondaryActivate"><arg type="i" name="x" direction="in"/><arg type="i" name="y" direction="in"/></method>
    <method name="ContextMenu"><arg type="i" name="x" direction="in"/><arg type="i" name="y" direction="in"/></method>
    <signal name="NewToolTip"/>
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="u" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
  </interface>
</node>
)xml";

constexpr const char* kMenuIntrospectionXml = R"xml(<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" name="xml_data" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" name="interface_name" direction="in"/><arg type="s" name="property_name" direction="in"/><arg type="v" name="value" direction="out"/></method>
    <method name="GetAll"><arg type="s" name="interface_name" direction="in"/><arg type="a{sv}" name="properties" direction="out"/></method>
  </interface>
  <interface name="com.canonical.dbusmenu">
    <method name="GetLayout"><arg type="i" name="parentId" direction="in"/><arg type="i" name="recursionDepth" direction="in"/><arg type="as" name="propertyNames" direction="in"/><arg type="u" name="revision" direction="out"/><arg type="(ia{sv}av)" name="layout" direction="out"/></method>
    <method name="GetGroupProperties"><arg type="ai" name="ids" direction="in"/><arg type="as" name="propertyNames" direction="in"/><arg type="a(ia{sv})" name="properties" direction="out"/></method>
    <method name="GetProperty"><arg type="i" name="id" direction="in"/><arg type="s" name="name" direction="in"/><arg type="v" name="value" direction="out"/></method>
    <method name="Event"><arg type="i" name="id" direction="in"/><arg type="s" name="eventId" direction="in"/><arg type="v" name="data" direction="in"/><arg type="u" name="timestamp" direction="in"/></method>
    <method name="EventGroup"><arg type="a(isvu)" name="events" direction="in"/><arg type="ai" name="idErrors" direction="out"/></method>
    <method name="AboutToShow"><arg type="i" name="id" direction="in"/><arg type="b" name="needUpdate" direction="out"/></method>
    <signal name="LayoutUpdated"><arg type="u" name="revision"/><arg type="i" name="parent"/></signal>
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
  </interface>
</node>
)xml";

void append_dict_string(const DbusApi& api,
                        DbusApi::DBusMessageIter* dict,
                        const char* key,
                        const char* val) noexcept {
    DbusApi::DBusMessageIter entry{};
    DbusApi::DBusMessageIter var{};
    api.msg_iter_open_container(dict, DbusApi::kTypeDictEntry, nullptr, &entry);
    api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
    api.msg_iter_open_container(&entry, DbusApi::kTypeVariant, "s", &var);
    api.msg_iter_append_basic(&var, DbusApi::kTypeString, &val);
    api.msg_iter_close_container(&entry, &var);
    api.msg_iter_close_container(dict, &entry);
}

void append_dict_bool(const DbusApi& api,
                      DbusApi::DBusMessageIter* dict,
                      const char* key,
                      bool val) noexcept {
    DbusApi::DBusMessageIter entry{};
    DbusApi::DBusMessageIter var{};
    const DbusApi::dbus_bool_t b = val ? 1U : 0U;
    api.msg_iter_open_container(dict, DbusApi::kTypeDictEntry, nullptr, &entry);
    api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
    api.msg_iter_open_container(&entry, DbusApi::kTypeVariant, "b", &var);
    api.msg_iter_append_basic(&var, DbusApi::kTypeBoolean, &b);
    api.msg_iter_close_container(&entry, &var);
    api.msg_iter_close_container(dict, &entry);
}

void append_dict_int32(const DbusApi& api,
                       DbusApi::DBusMessageIter* dict,
                       const char* key,
                       std::int32_t val) noexcept {
    DbusApi::DBusMessageIter entry{};
    DbusApi::DBusMessageIter var{};
    api.msg_iter_open_container(dict, DbusApi::kTypeDictEntry, nullptr, &entry);
    api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
    api.msg_iter_open_container(&entry, DbusApi::kTypeVariant, "i", &var);
    api.msg_iter_append_basic(&var, DbusApi::kTypeInt32, &val);
    api.msg_iter_close_container(&entry, &var);
    api.msg_iter_close_container(dict, &entry);
}

void append_dict_uint32(const DbusApi& api,
                        DbusApi::DBusMessageIter* dict,
                        const char* key,
                        std::uint32_t val) noexcept {
    DbusApi::DBusMessageIter entry{};
    DbusApi::DBusMessageIter var{};
    api.msg_iter_open_container(dict, DbusApi::kTypeDictEntry, nullptr, &entry);
    api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
    api.msg_iter_open_container(&entry, DbusApi::kTypeVariant, "u", &var);
    api.msg_iter_append_basic(&var, DbusApi::kTypeUint32, &val);
    api.msg_iter_close_container(&entry, &var);
    api.msg_iter_close_container(dict, &entry);
}

void append_dict_object_path(const DbusApi& api,
                             DbusApi::DBusMessageIter* dict,
                             const char* key,
                             const char* path) noexcept {
    DbusApi::DBusMessageIter entry{};
    DbusApi::DBusMessageIter var{};
    api.msg_iter_open_container(dict, DbusApi::kTypeDictEntry, nullptr, &entry);
    api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
    api.msg_iter_open_container(&entry, DbusApi::kTypeVariant, "o", &var);
    api.msg_iter_append_basic(&var, DbusApi::kTypeObjectPath, &path);
    api.msg_iter_close_container(&entry, &var);
    api.msg_iter_close_container(dict, &entry);
}

void append_tooltip_value(const DbusApi& api,
                          DbusApi::DBusMessageIter* iter,
                          const std::string& description) noexcept {
    DbusApi::DBusMessageIter st{};
    DbusApi::DBusMessageIter pix{};
    const char* empty = "";
    const char* title = "Kasumi";
    const char* desc = description.c_str();
    api.msg_iter_open_container(iter, DbusApi::kTypeStruct, nullptr, &st);
    api.msg_iter_append_basic(&st, DbusApi::kTypeString, &empty);
    api.msg_iter_open_container(&st, DbusApi::kTypeArray, "(iiay)", &pix);
    api.msg_iter_close_container(&st, &pix);
    api.msg_iter_append_basic(&st, DbusApi::kTypeString, &title);
    api.msg_iter_append_basic(&st, DbusApi::kTypeString, &desc);
    api.msg_iter_close_container(iter, &st);
}

bool append_sni_property(const DbusApi& api,
                         DbusApi::DBusMessageIter* var_out,
                         std::string_view prop,
                         const SystemTrayState& state) noexcept {
    auto wrap_str = [&](const char* val) {
        DbusApi::DBusMessageIter var{};
        api.msg_iter_open_container(var_out, DbusApi::kTypeVariant, "s", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeString, &val);
        api.msg_iter_close_container(var_out, &var);
    };
    if (prop == "Category") {
        wrap_str("ApplicationStatus");
        return true;
    }
    if (prop == "Id") {
        wrap_str("kasumi");
        return true;
    }
    if (prop == "Title") {
        wrap_str("Kasumi");
        return true;
    }
    if (prop == "Status") {
        wrap_str("Active");
        return true;
    }
    if (prop == "IconName") {
        wrap_str("application-x-executable");
        return true;
    }
    if (prop == "IconThemePath") {
        wrap_str("");
        return true;
    }
    if (prop == "WindowId") {
        DbusApi::DBusMessageIter var{};
        const std::uint32_t win = 0U;
        api.msg_iter_open_container(var_out, DbusApi::kTypeVariant, "u", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeUint32, &win);
        api.msg_iter_close_container(var_out, &var);
        return true;
    }
    if (prop == "ItemIsMenu") {
        DbusApi::DBusMessageIter var{};
        const DbusApi::dbus_bool_t is_menu = 0U;
        api.msg_iter_open_container(var_out, DbusApi::kTypeVariant, "b", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeBoolean, &is_menu);
        api.msg_iter_close_container(var_out, &var);
        return true;
    }
    if (prop == "Menu") {
        DbusApi::DBusMessageIter var{};
        const char* menu_path = "/MenuBar";
        api.msg_iter_open_container(var_out, DbusApi::kTypeVariant, "o", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeObjectPath, &menu_path);
        api.msg_iter_close_container(var_out, &var);
        return true;
    }
    if (prop == "ToolTip") {
        DbusApi::DBusMessageIter var{};
        api.msg_iter_open_container(
            var_out, DbusApi::kTypeVariant, "(sa(iiay)ss)", &var);
        append_tooltip_value(api, &var, state.tooltip);
        api.msg_iter_close_container(var_out, &var);
        return true;
    }
    return false;
}

void append_menu_item_props(const DbusApi& api,
                            DbusApi::DBusMessageIter* dict,
                            std::int32_t id,
                            const SystemTrayState& state) noexcept {
    switch (id) {
        case 0:
            append_dict_string(api, dict, "children-display", "submenu");
            break;
        case kMenuAutostart:
            append_dict_string(api, dict, "label", "Autostart");
            append_dict_bool(api, dict, "enabled", state.autostart_supported);
            append_dict_bool(api, dict, "visible", true);
            append_dict_string(api, dict, "toggle-type", "checkmark");
            append_dict_int32(
                api, dict, "toggle-state", state.autostart_enabled ? 1 : 0);
            break;
        case kMenuSep1:
        case kMenuSep2:
        case kMenuSep3:
            append_dict_string(api, dict, "type", "separator");
            break;
        case kMenuStart:
            append_dict_string(api, dict, "label", "Start Kasumi");
            append_dict_bool(api, dict, "enabled", !state.daemon_running);
            append_dict_bool(api, dict, "visible", true);
            break;
        case kMenuStop:
            append_dict_string(api, dict, "label", "Stop Kasumi");
            append_dict_bool(api, dict, "enabled", state.daemon_running);
            append_dict_bool(api, dict, "visible", true);
            break;
        case kMenuOpenWeb:
            append_dict_string(api, dict, "label", "Open Kasumi");
            append_dict_bool(api, dict, "enabled", true);
            append_dict_bool(api, dict, "visible", true);
            break;
        case kMenuOpenConfig:
            append_dict_string(api, dict, "label", "Open Config Folder");
            append_dict_bool(api, dict, "enabled", true);
            append_dict_bool(api, dict, "visible", true);
            break;
        case kMenuShowLogs:
            append_dict_string(api, dict, "label", "Show Logs");
            append_dict_bool(api, dict, "enabled", true);
            append_dict_bool(api, dict, "visible", true);
            break;
        case kMenuExit:
            append_dict_string(api, dict, "label", "Exit");
            append_dict_bool(api, dict, "enabled", true);
            append_dict_bool(api, dict, "visible", true);
            break;
        default:
            break;
    }
}

bool append_menu_item_property_variant(const DbusApi& api,
                                       DbusApi::DBusMessageIter* out,
                                       std::int32_t id,
                                       std::string_view prop,
                                       const SystemTrayState& state) noexcept {
    auto append_str = [&](const char* value) noexcept {
        DbusApi::DBusMessageIter var{};
        api.msg_iter_open_container(out, DbusApi::kTypeVariant, "s", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeString, &value);
        api.msg_iter_close_container(out, &var);
        return true;
    };
    auto append_bool = [&](bool value) noexcept {
        DbusApi::DBusMessageIter var{};
        const DbusApi::dbus_bool_t b = value ? 1U : 0U;
        api.msg_iter_open_container(out, DbusApi::kTypeVariant, "b", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeBoolean, &b);
        api.msg_iter_close_container(out, &var);
        return true;
    };
    auto append_i32 = [&](std::int32_t value) noexcept {
        DbusApi::DBusMessageIter var{};
        api.msg_iter_open_container(out, DbusApi::kTypeVariant, "i", &var);
        api.msg_iter_append_basic(&var, DbusApi::kTypeInt32, &value);
        api.msg_iter_close_container(out, &var);
        return true;
    };

    switch (id) {
        case 0:
            if (prop == "children-display") {
                return append_str("submenu");
            }
            return false;
        case kMenuAutostart:
            if (prop == "label") {
                return append_str("Autostart");
            }
            if (prop == "enabled") {
                return append_bool(state.autostart_supported);
            }
            if (prop == "visible") {
                return append_bool(true);
            }
            if (prop == "toggle-type") {
                return append_str("checkmark");
            }
            if (prop == "toggle-state") {
                return append_i32(state.autostart_enabled ? 1 : 0);
            }
            return false;
        case kMenuSep1:
        case kMenuSep2:
        case kMenuSep3:
            if (prop == "type") {
                return append_str("separator");
            }
            return false;
        case kMenuStart:
            if (prop == "label") {
                return append_str("Start Kasumi");
            }
            if (prop == "enabled") {
                return append_bool(!state.daemon_running);
            }
            if (prop == "visible") {
                return append_bool(true);
            }
            return false;
        case kMenuStop:
            if (prop == "label") {
                return append_str("Stop Kasumi");
            }
            if (prop == "enabled") {
                return append_bool(state.daemon_running);
            }
            if (prop == "visible") {
                return append_bool(true);
            }
            return false;
        case kMenuOpenWeb:
        case kMenuOpenConfig:
        case kMenuShowLogs:
        case kMenuExit:
            if (prop == "label") {
                const char* label = "Exit";
                if (id == kMenuOpenWeb) {
                    label = "Open Kasumi";
                } else if (id == kMenuOpenConfig) {
                    label = "Open Config Folder";
                } else if (id == kMenuShowLogs) {
                    label = "Show Logs";
                }
                return append_str(label);
            }
            if (prop == "enabled" || prop == "visible") {
                return append_bool(true);
            }
            return false;
        default:
            return false;
    }
}

void append_menu_layout_node(const DbusApi& api,
                             DbusApi::DBusMessageIter* parent_iter,
                             std::int32_t id,
                             int recursion_depth,
                             const SystemTrayState& state) noexcept {
    DbusApi::DBusMessageIter node_struct{};
    DbusApi::DBusMessageIter props{};
    DbusApi::DBusMessageIter children{};
    api.msg_iter_open_container(
        parent_iter, DbusApi::kTypeStruct, nullptr, &node_struct);
    api.msg_iter_append_basic(&node_struct, DbusApi::kTypeInt32, &id);
    api.msg_iter_open_container(&node_struct, DbusApi::kTypeArray, "{sv}", &props);
    append_menu_item_props(api, &props, id, state);
    api.msg_iter_close_container(&node_struct, &props);
    api.msg_iter_open_container(&node_struct, DbusApi::kTypeArray, "v", &children);
    if (id == 0 && recursion_depth != 0) {
        const std::int32_t child_ids[] = {kMenuAutostart,
                                          kMenuSep1,
                                          kMenuStart,
                                          kMenuStop,
                                          kMenuSep2,
                                          kMenuOpenWeb,
                                          kMenuOpenConfig,
                                          kMenuShowLogs,
                                          kMenuSep3,
                                          kMenuExit};
        const int next_depth =
            recursion_depth < 0 ? -1 : recursion_depth - 1;
        for (const auto cid : child_ids) {
            DbusApi::DBusMessageIter child_var{};
            api.msg_iter_open_container(
                &children, DbusApi::kTypeVariant, "(ia{sv}av)", &child_var);
            append_menu_layout_node(api, &child_var, cid, next_depth, state);
            api.msg_iter_close_container(&children, &child_var);
        }
    }
    api.msg_iter_close_container(&node_struct, &children);
    api.msg_iter_close_container(parent_iter, &node_struct);
}

bool spawn_xdg_open(const char* target) noexcept {
    if (target == nullptr || *target == '\0') {
        return false;
    }
    const bool use_manager_environment = !has_graphical_session();
    const pid_t pid = ::fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        static_cast<void>(::setsid());
        const pid_t grand = ::fork();
        if (grand < 0) {
            ::_exit(127);
        }
        if (grand > 0) {
            ::_exit(0);
        }
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            static_cast<void>(::dup2(devnull, STDIN_FILENO));
            static_cast<void>(::dup2(devnull, STDOUT_FILENO));
            static_cast<void>(::dup2(devnull, STDERR_FILENO));
            if (devnull > 2) {
                static_cast<void>(::close(devnull));
            }
        }
        if (use_manager_environment) {
            // A user service started before login may lack the display
            // variables that the desktop later imports into systemd.
            ::execlp("systemd-run",
                     "systemd-run",
                     "--user",
                     "--quiet",
                     "--collect",
                     "--property=ExitType=cgroup",
                     "--expand-environment=no",
                     "--",
                     "xdg-open",
                     target,
                     static_cast<char*>(nullptr));
        }
        ::execlp("xdg-open", "xdg-open", target, static_cast<char*>(nullptr));
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

} // namespace

struct SystemTrayStateImpl {
    SystemTrayCallbacks callbacks;
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<std::function<void()>> action_queue;
    bool worker_stop = false;
    std::thread action_thread;
    std::thread dbus_thread;
    DbusApi::DBusConnection* conn = nullptr;
    std::string service_name;
    DbusApi::DBusPendingCall* registration = nullptr;
    bool watcher_present = false;
    std::chrono::steady_clock::time_point next_registration{};
    bool sni_registered = false;
    bool menu_registered = false;
    bool filter_added = false;
    std::uint32_t menu_revision = 1;
    SystemTrayState last_state{};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> refresh_pending{false};
    std::atomic<bool> running{false};
    std::atomic<bool> active{false};
};

namespace {

std::atomic<std::uint64_t> g_sni_instance_seq{0};

void enqueue_action(SystemTrayStateImpl& impl,
                    std::function<void()> fn) noexcept {
    if (!fn) {
        return;
    }
    try {
        {
            std::lock_guard lock(impl.mutex);
            if (impl.worker_stop) {
                return;
            }
            impl.action_queue.push_back(std::move(fn));
        }
        impl.cv.notify_one();
    } catch (...) {
    }
}

void action_worker_loop(SystemTrayStateImpl& impl) noexcept {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock lock(impl.mutex);
            impl.cv.wait(lock, [&] {
                return impl.worker_stop || !impl.action_queue.empty();
            });
            if (impl.worker_stop && impl.action_queue.empty()) {
                break;
            }
            task = std::move(impl.action_queue.front());
            impl.action_queue.pop_front();
        }
        if (task) {
            try {
                task();
            } catch (...) {
            }
        }
    }
}

SystemTrayState poll_current_state(SystemTrayStateImpl& impl) noexcept {
    SystemTrayState state;
    if (impl.callbacks.query_state) {
        try {
            state = impl.callbacks.query_state();
        } catch (...) {
        }
    }
    return state;
}

void dispatch_menu_click(SystemTrayStateImpl& impl, std::int32_t id) noexcept {
    switch (id) {
        case kMenuAutostart:
            enqueue_action(impl, impl.callbacks.on_toggle_autostart);
            break;
        case kMenuStart:
            enqueue_action(impl, impl.callbacks.on_start_daemon);
            break;
        case kMenuStop:
            enqueue_action(impl, impl.callbacks.on_stop_daemon);
            break;
        case kMenuOpenWeb:
            enqueue_action(impl, impl.callbacks.on_open_web_ui);
            break;
        case kMenuOpenConfig:
            enqueue_action(impl, impl.callbacks.on_open_config_folder);
            break;
        case kMenuShowLogs:
            enqueue_action(impl, impl.callbacks.on_show_logs);
            break;
        case kMenuExit:
            enqueue_action(impl, impl.callbacks.on_exit);
            break;
        default:
            break;
    }
}

void update_registration(const DbusApi& api,
                         SystemTrayStateImpl& impl) noexcept {
    if (!impl.watcher_present || impl.active.load(std::memory_order_relaxed)) {
        return;
    }
    if (impl.registration != nullptr) {
        if (api.pending_get_completed(impl.registration)) {
            auto* reply = api.pending_steal_reply(impl.registration);
            api.pending_unref(impl.registration);
            impl.registration = nullptr;
            if (reply != nullptr) {
                impl.active.store(api.msg_get_type(reply) ==
                                      DbusApi::kMessageMethodReturn,
                                  std::memory_order_release);
                api.msg_unref(reply);
            }
            impl.next_registration =
                std::chrono::steady_clock::now() + std::chrono::seconds{2};
        }
        return;
    }
    if (std::chrono::steady_clock::now() < impl.next_registration) {
        return;
    }
    impl.next_registration =
        std::chrono::steady_clock::now() + std::chrono::seconds{2};
    DbusApi::DBusMessage* msg = api.msg_new_method_call(
        kSniWatcherService,
        kSniWatcherPath,
        kSniWatcherInterface,
        "RegisterStatusNotifierItem");
    if (msg == nullptr) {
        return;
    }
    const char* name_cstr = impl.service_name.c_str();
    if (api.msg_append_args(
            msg, DbusApi::kTypeString, &name_cstr, DbusApi::kTypeInvalid)) {
        // The watcher may read our exported properties before replying.
        api.conn_send_with_reply(impl.conn, msg, &impl.registration, 5000);
    }
    api.msg_unref(msg);
}

int sni_message_handler(DbusApi::DBusConnection* conn,
                        DbusApi::DBusMessage* msg,
                        void* user_data) noexcept {
    auto* impl = static_cast<SystemTrayStateImpl*>(user_data);
    const auto& api = dbus_api();
    if (impl == nullptr || !api.loaded) {
        return DbusApi::kHandlerNotYetHandled;
    }

    if (api.msg_is_method_call(msg, kIntrospectInterface, "Introspect")) {
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            const char* xml = kSniIntrospectionXml;
            api.msg_append_args(
                reply, DbusApi::kTypeString, &xml, DbusApi::kTypeInvalid);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kPropsInterface, "Get")) {
        const char* iface = nullptr;
        const char* prop = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        if (api.msg_get_args(msg,
                             &err,
                             DbusApi::kTypeString,
                             &iface,
                             DbusApi::kTypeString,
                             &prop,
                             DbusApi::kTypeInvalid)) {
            if (iface != nullptr && std::string_view{iface} == kSniInterface &&
                prop != nullptr) {
                const auto state = poll_current_state(*impl);
                auto* reply = api.msg_new_method_return(msg);
                if (reply != nullptr) {
                    DbusApi::DBusMessageIter iter{};
                    api.msg_iter_init_append(reply, &iter);
                    if (append_sni_property(api, &iter, prop, state)) {
                        api.conn_send(conn, reply, nullptr);
                        api.conn_flush(conn);
                        api.msg_unref(reply);
                        api.error_free(&err);
                        return DbusApi::kHandlerHandled;
                    }
                    api.msg_unref(reply);
                }
            }
        }
        api.error_free(&err);
        auto* reply = api.msg_new_error(
            msg, "org.freedesktop.DBus.Error.UnknownProperty", "unknown property");
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kPropsInterface, "GetAll")) {
        const char* iface = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        static_cast<void>(api.msg_get_args(
            msg, &err, DbusApi::kTypeString, &iface, DbusApi::kTypeInvalid));
        api.error_free(&err);
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            const auto state = poll_current_state(*impl);
            DbusApi::DBusMessageIter iter{};
            DbusApi::DBusMessageIter dict{};
            api.msg_iter_init_append(reply, &iter);
            api.msg_iter_open_container(
                &iter, DbusApi::kTypeArray, "{sv}", &dict);
            if (iface == nullptr || *iface == '\0' ||
                std::string_view{iface} == kSniInterface) {
                append_dict_string(api, &dict, "Category", "ApplicationStatus");
                append_dict_string(api, &dict, "Id", "kasumi");
                append_dict_string(api, &dict, "Title", "Kasumi");
                append_dict_string(api, &dict, "Status", "Active");
                append_dict_uint32(api, &dict, "WindowId", 0U);
                append_dict_string(
                    api, &dict, "IconName", "application-x-executable");
                append_dict_string(api, &dict, "IconThemePath", "");
                append_dict_bool(api, &dict, "ItemIsMenu", false);
                append_dict_object_path(api, &dict, "Menu", "/MenuBar");
                DbusApi::DBusMessageIter entry{};
                DbusApi::DBusMessageIter var{};
                const char* tip_key = "ToolTip";
                api.msg_iter_open_container(
                    &dict, DbusApi::kTypeDictEntry, nullptr, &entry);
                api.msg_iter_append_basic(
                    &entry, DbusApi::kTypeString, &tip_key);
                api.msg_iter_open_container(
                    &entry, DbusApi::kTypeVariant, "(sa(iiay)ss)", &var);
                append_tooltip_value(api, &var, state.tooltip);
                api.msg_iter_close_container(&entry, &var);
                api.msg_iter_close_container(&dict, &entry);
            }
            api.msg_iter_close_container(&iter, &dict);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kSniInterface, "Activate") ||
        api.msg_is_method_call(msg, kSniInterface, "SecondaryActivate")) {
        enqueue_action(*impl, impl->callbacks.on_open_web_ui);
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kSniInterface, "ContextMenu")) {
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    return DbusApi::kHandlerNotYetHandled;
}

int menu_message_handler(DbusApi::DBusConnection* conn,
                         DbusApi::DBusMessage* msg,
                         void* user_data) noexcept {
    auto* impl = static_cast<SystemTrayStateImpl*>(user_data);
    const auto& api = dbus_api();
    if (impl == nullptr || !api.loaded) {
        return DbusApi::kHandlerNotYetHandled;
    }

    if (api.msg_is_method_call(msg, kIntrospectInterface, "Introspect")) {
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            const char* xml = kMenuIntrospectionXml;
            api.msg_append_args(
                reply, DbusApi::kTypeString, &xml, DbusApi::kTypeInvalid);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kPropsInterface, "Get")) {
        const char* iface = nullptr;
        const char* prop = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        const bool ok = api.msg_get_args(msg,
                                         &err,
                                         DbusApi::kTypeString,
                                         &iface,
                                         DbusApi::kTypeString,
                                         &prop,
                                         DbusApi::kTypeInvalid);
        api.error_free(&err);
        if (ok && iface != nullptr &&
            std::string_view{iface} == kDbusMenuInterface && prop != nullptr) {
            const std::string_view p{prop};
            auto* reply = api.msg_new_method_return(msg);
            if (reply != nullptr) {
                DbusApi::DBusMessageIter iter{};
                DbusApi::DBusMessageIter var{};
                api.msg_iter_init_append(reply, &iter);
                if (p == "Version") {
                    const std::uint32_t ver = 3U;
                    api.msg_iter_open_container(
                        &iter, DbusApi::kTypeVariant, "u", &var);
                    api.msg_iter_append_basic(&var, DbusApi::kTypeUint32, &ver);
                    api.msg_iter_close_container(&iter, &var);
                    api.conn_send(conn, reply, nullptr);
                    api.conn_flush(conn);
                    api.msg_unref(reply);
                    return DbusApi::kHandlerHandled;
                }
                if (p == "TextDirection" || p == "Status") {
                    const char* val = p == "TextDirection" ? "ltr" : "normal";
                    api.msg_iter_open_container(
                        &iter, DbusApi::kTypeVariant, "s", &var);
                    api.msg_iter_append_basic(&var, DbusApi::kTypeString, &val);
                    api.msg_iter_close_container(&iter, &var);
                    api.conn_send(conn, reply, nullptr);
                    api.conn_flush(conn);
                    api.msg_unref(reply);
                    return DbusApi::kHandlerHandled;
                }
                if (p == "IconThemePath") {
                    DbusApi::DBusMessageIter arr{};
                    api.msg_iter_open_container(
                        &iter, DbusApi::kTypeVariant, "as", &var);
                    api.msg_iter_open_container(
                        &var, DbusApi::kTypeArray, "s", &arr);
                    api.msg_iter_close_container(&var, &arr);
                    api.msg_iter_close_container(&iter, &var);
                    api.conn_send(conn, reply, nullptr);
                    api.conn_flush(conn);
                    api.msg_unref(reply);
                    return DbusApi::kHandlerHandled;
                }
                api.msg_unref(reply);
            }
        }
        auto* reply = api.msg_new_error(
            msg, "org.freedesktop.DBus.Error.UnknownProperty", "unknown property");
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kPropsInterface, "GetAll")) {
        const char* iface = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        static_cast<void>(api.msg_get_args(
            msg, &err, DbusApi::kTypeString, &iface, DbusApi::kTypeInvalid));
        api.error_free(&err);
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            DbusApi::DBusMessageIter iter{};
            DbusApi::DBusMessageIter dict{};
            api.msg_iter_init_append(reply, &iter);
            api.msg_iter_open_container(
                &iter, DbusApi::kTypeArray, "{sv}", &dict);
            if (iface == nullptr || *iface == '\0' ||
                std::string_view{iface} == kDbusMenuInterface) {
                append_dict_uint32(api, &dict, "Version", 3U);
                append_dict_string(api, &dict, "TextDirection", "ltr");
                append_dict_string(api, &dict, "Status", "normal");
                DbusApi::DBusMessageIter entry{};
                DbusApi::DBusMessageIter var{};
                DbusApi::DBusMessageIter arr{};
                const char* key = "IconThemePath";
                api.msg_iter_open_container(
                    &dict, DbusApi::kTypeDictEntry, nullptr, &entry);
                api.msg_iter_append_basic(&entry, DbusApi::kTypeString, &key);
                api.msg_iter_open_container(
                    &entry, DbusApi::kTypeVariant, "as", &var);
                api.msg_iter_open_container(
                    &var, DbusApi::kTypeArray, "s", &arr);
                api.msg_iter_close_container(&var, &arr);
                api.msg_iter_close_container(&entry, &var);
                api.msg_iter_close_container(&dict, &entry);
            }
            api.msg_iter_close_container(&iter, &dict);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "GetLayout")) {
        std::int32_t parent_id = 0;
        std::int32_t recursion_depth = -1;
        DbusApi::DBusMessageIter req_iter{};
        if (api.msg_iter_init(msg, &req_iter)) {
            if (api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeInt32) {
                api.msg_iter_get_basic(&req_iter, &parent_id);
            }
            if (api.msg_iter_next(&req_iter) &&
                api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeInt32) {
                api.msg_iter_get_basic(&req_iter, &recursion_depth);
            }
        }
        const auto state = poll_current_state(*impl);
        impl->last_state = state;
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            DbusApi::DBusMessageIter iter{};
            api.msg_iter_init_append(reply, &iter);
            api.msg_iter_append_basic(
                &iter, DbusApi::kTypeUint32, &impl->menu_revision);
            append_menu_layout_node(
                api, &iter, parent_id, recursion_depth, state);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "GetProperty")) {
        std::int32_t id = 0;
        const char* prop = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        const bool ok = api.msg_get_args(msg,
                                         &err,
                                         DbusApi::kTypeInt32,
                                         &id,
                                         DbusApi::kTypeString,
                                         &prop,
                                         DbusApi::kTypeInvalid);
        api.error_free(&err);
        if (ok && prop != nullptr) {
            const auto state = poll_current_state(*impl);
            auto* reply = api.msg_new_method_return(msg);
            if (reply != nullptr) {
                DbusApi::DBusMessageIter iter{};
                api.msg_iter_init_append(reply, &iter);
                if (append_menu_item_property_variant(
                        api, &iter, id, prop, state)) {
                    api.conn_send(conn, reply, nullptr);
                    api.conn_flush(conn);
                    api.msg_unref(reply);
                    return DbusApi::kHandlerHandled;
                }
                api.msg_unref(reply);
            }
        }
        auto* reply = api.msg_new_error(
            msg, "org.freedesktop.DBus.Error.UnknownProperty", "unknown property");
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "GetGroupProperties")) {
        std::vector<std::int32_t> ids;
        DbusApi::DBusMessageIter req_iter{};
        if (api.msg_iter_init(msg, &req_iter) &&
            api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeArray) {
            DbusApi::DBusMessageIter arr{};
            api.msg_iter_recurse(&req_iter, &arr);
            while (api.msg_iter_get_arg_type(&arr) == DbusApi::kTypeInt32) {
                std::int32_t id = 0;
                api.msg_iter_get_basic(&arr, &id);
                ids.push_back(id);
                api.msg_iter_next(&arr);
            }
        }
        const auto state = poll_current_state(*impl);
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            DbusApi::DBusMessageIter iter{};
            DbusApi::DBusMessageIter list{};
            api.msg_iter_init_append(reply, &iter);
            api.msg_iter_open_container(
                &iter, DbusApi::kTypeArray, "(ia{sv})", &list);
            for (const auto id : ids) {
                DbusApi::DBusMessageIter st{};
                DbusApi::DBusMessageIter dict{};
                api.msg_iter_open_container(
                    &list, DbusApi::kTypeStruct, nullptr, &st);
                api.msg_iter_append_basic(&st, DbusApi::kTypeInt32, &id);
                api.msg_iter_open_container(
                    &st, DbusApi::kTypeArray, "{sv}", &dict);
                append_menu_item_props(api, &dict, id, state);
                api.msg_iter_close_container(&st, &dict);
                api.msg_iter_close_container(&list, &st);
            }
            api.msg_iter_close_container(&iter, &list);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "AboutToShow")) {
        const auto state = poll_current_state(*impl);
        const bool changed =
            state.daemon_running != impl->last_state.daemon_running ||
            state.autostart_supported != impl->last_state.autostart_supported ||
            state.autostart_enabled != impl->last_state.autostart_enabled ||
            state.tooltip != impl->last_state.tooltip;
        if (changed) {
            impl->last_state = state;
            ++impl->menu_revision;
        }
        const DbusApi::dbus_bool_t need_update = changed ? 1U : 0U;
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            api.msg_append_args(reply,
                                DbusApi::kTypeBoolean,
                                &need_update,
                                DbusApi::kTypeInvalid);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "Event")) {
        std::int32_t id = 0;
        const char* event_id = nullptr;
        DbusApi::DBusMessageIter req_iter{};
        if (api.msg_iter_init(msg, &req_iter)) {
            if (api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeInt32) {
                api.msg_iter_get_basic(&req_iter, &id);
            }
            if (api.msg_iter_next(&req_iter) &&
                api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeString) {
                api.msg_iter_get_basic(&req_iter, &event_id);
            }
        }
        if (event_id != nullptr && std::string_view{event_id} == "clicked") {
            dispatch_menu_click(*impl, id);
        }
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    if (api.msg_is_method_call(msg, kDbusMenuInterface, "EventGroup")) {
        DbusApi::DBusMessageIter req_iter{};
        if (api.msg_iter_init(msg, &req_iter) &&
            api.msg_iter_get_arg_type(&req_iter) == DbusApi::kTypeArray) {
            DbusApi::DBusMessageIter arr{};
            api.msg_iter_recurse(&req_iter, &arr);
            while (api.msg_iter_get_arg_type(&arr) == DbusApi::kTypeStruct) {
                DbusApi::DBusMessageIter item{};
                std::int32_t id = 0;
                const char* event_id = nullptr;
                api.msg_iter_recurse(&arr, &item);
                if (api.msg_iter_get_arg_type(&item) == DbusApi::kTypeInt32) {
                    api.msg_iter_get_basic(&item, &id);
                }
                if (api.msg_iter_next(&item) &&
                    api.msg_iter_get_arg_type(&item) == DbusApi::kTypeString) {
                    api.msg_iter_get_basic(&item, &event_id);
                }
                if (event_id != nullptr &&
                    std::string_view{event_id} == "clicked") {
                    dispatch_menu_click(*impl, id);
                }
                api.msg_iter_next(&arr);
            }
        }
        auto* reply = api.msg_new_method_return(msg);
        if (reply != nullptr) {
            DbusApi::DBusMessageIter iter{};
            DbusApi::DBusMessageIter errors{};
            api.msg_iter_init_append(reply, &iter);
            api.msg_iter_open_container(
                &iter, DbusApi::kTypeArray, "i", &errors);
            api.msg_iter_close_container(&iter, &errors);
            api.conn_send(conn, reply, nullptr);
            api.conn_flush(conn);
            api.msg_unref(reply);
        }
        return DbusApi::kHandlerHandled;
    }

    return DbusApi::kHandlerNotYetHandled;
}

void cancel_registration(const DbusApi& api,
                         SystemTrayStateImpl& impl) noexcept {
    if (impl.registration != nullptr) {
        api.pending_cancel(impl.registration);
        api.pending_unref(impl.registration);
        impl.registration = nullptr;
    }
}

int watcher_filter_handler(DbusApi::DBusConnection*,
                           DbusApi::DBusMessage* msg,
                           void* user_data) noexcept {
    auto* impl = static_cast<SystemTrayStateImpl*>(user_data);
    const auto& api = dbus_api();
    if (impl == nullptr || !api.loaded) {
        return DbusApi::kHandlerNotYetHandled;
    }
    if (api.msg_is_signal(msg, "org.freedesktop.DBus", "NameOwnerChanged")) {
        const char* name = nullptr;
        const char* old_owner = nullptr;
        const char* new_owner = nullptr;
        DbusApi::DBusError err{};
        api.error_init(&err);
        if (api.msg_get_args(msg,
                             &err,
                             DbusApi::kTypeString,
                             &name,
                             DbusApi::kTypeString,
                             &old_owner,
                             DbusApi::kTypeString,
                             &new_owner,
                             DbusApi::kTypeInvalid)) {
            if (name != nullptr &&
                std::string_view{name} == kSniWatcherService) {
                cancel_registration(api, *impl);
                impl->active.store(false, std::memory_order_release);
                impl->watcher_present =
                    new_owner != nullptr && *new_owner != '\0';
                impl->next_registration = {};
            }
        }
        api.error_free(&err);
    }
    return DbusApi::kHandlerNotYetHandled;
}

void dbus_loop(SystemTrayStateImpl& impl) noexcept {
    const auto& api = dbus_api();
    while (!impl.stop_requested.load(std::memory_order_acquire)) {
        update_registration(api, impl);
        if (impl.refresh_pending.exchange(false, std::memory_order_acq_rel)) {
            impl.last_state = poll_current_state(impl);
            ++impl.menu_revision;
            if (auto* layout_sig = api.msg_new_signal(
                    "/MenuBar", kDbusMenuInterface, "LayoutUpdated")) {
                const std::int32_t parent = 0;
                api.msg_append_args(layout_sig,
                                    DbusApi::kTypeUint32,
                                    &impl.menu_revision,
                                    DbusApi::kTypeInt32,
                                    &parent,
                                    DbusApi::kTypeInvalid);
                api.conn_send(impl.conn, layout_sig, nullptr);
                api.msg_unref(layout_sig);
            }
            if (auto* tip_sig = api.msg_new_signal(
                    "/StatusNotifierItem", kSniInterface, "NewToolTip")) {
                api.conn_send(impl.conn, tip_sig, nullptr);
                api.msg_unref(tip_sig);
            }
            api.conn_flush(impl.conn);
        }
        if (!api.conn_read_write_dispatch(impl.conn, 100)) {
            break;
        }
    }
    cancel_registration(api, impl);
    impl.active.store(false, std::memory_order_release);
    impl.running.store(false, std::memory_order_release);
}

bool watcher_has_owner(const DbusApi& api,
                       DbusApi::DBusConnection* conn) noexcept {
    auto* msg = api.msg_new_method_call("org.freedesktop.DBus",
                                        "/org/freedesktop/DBus",
                                        "org.freedesktop.DBus",
                                        "NameHasOwner");
    if (msg == nullptr) {
        return false;
    }
    const char* target = kSniWatcherService;
    api.msg_append_args(
        msg, DbusApi::kTypeString, &target, DbusApi::kTypeInvalid);
    DbusApi::DBusError err{};
    api.error_init(&err);
    auto* reply = api.conn_send_with_reply_and_block(conn, msg, 2000, &err);
    api.msg_unref(msg);
    if (reply == nullptr || api.error_is_set(&err)) {
        api.error_free(&err);
        if (reply != nullptr) {
            api.msg_unref(reply);
        }
        return false;
    }
    DbusApi::dbus_bool_t has_owner = 0U;
    const bool parsed = api.msg_get_args(reply,
                                         &err,
                                         DbusApi::kTypeBoolean,
                                         &has_owner,
                                         DbusApi::kTypeInvalid);
    api.error_free(&err);
    api.msg_unref(reply);
    return parsed && has_owner != 0U;
}

} // namespace

void destroy_system_tray(SystemTrayStateImpl* impl) noexcept {
    if (impl == nullptr) {
        return;
    }
    impl->stop_requested.store(true, std::memory_order_release);
    if (impl->dbus_thread.joinable()) {
        if (impl->dbus_thread.get_id() == std::this_thread::get_id()) {
            impl->dbus_thread.detach();
        } else {
            impl->dbus_thread.join();
        }
    }
    const auto& api = dbus_api();
    if (impl->conn != nullptr && api.loaded) {
        if (impl->filter_added) {
            api.conn_remove_filter(impl->conn, &watcher_filter_handler, impl);
        }
        if (impl->sni_registered) {
            api.conn_unregister_object_path(impl->conn, "/StatusNotifierItem");
        }
        if (impl->menu_registered) {
            api.conn_unregister_object_path(impl->conn, "/MenuBar");
        }
        api.conn_close(impl->conn);
        api.conn_unref(impl->conn);
        impl->conn = nullptr;
    }
    {
        std::lock_guard lock(impl->mutex);
        impl->worker_stop = true;
    }
    impl->cv.notify_all();
    if (impl->action_thread.joinable()) {
        if (impl->action_thread.get_id() == std::this_thread::get_id()) {
            impl->action_thread.detach();
        } else {
            impl->action_thread.join();
        }
    }
    delete impl;
}

SystemTraySupport query_system_tray_support() noexcept {
    if (!has_session_dbus()) {
        return SystemTraySupport{
            .supported = false,
            .method = "headless",
            .detail = "session D-Bus is not available",
        };
    }
    if (!dbus_api().loaded) {
        return SystemTraySupport{
            .supported = false,
            .method = "headless",
            .detail = "libdbus-1.so.3 is not available",
        };
    }
    return SystemTraySupport{
        .supported = true,
        .method = "linux-status-notifier",
        .detail = "StatusNotifierItem D-Bus tray",
    };
}

std::expected<SystemTrayHandle, std::string>
start_system_tray(SystemTrayCallbacks callbacks) {
    const auto support = query_system_tray_support();
    if (!support.supported) {
        return std::unexpected(support.detail);
    }
    const auto& api = dbus_api();
    api.threads_init_default();

    DbusApi::DBusError err{};
    api.error_init(&err);
    auto* conn = api.bus_get_private(DbusApi::kBusSession, &err);
    if (conn == nullptr || api.error_is_set(&err)) {
        std::string detail =
            err.message != nullptr ? err.message : "failed to connect session D-Bus";
        api.error_free(&err);
        if (conn != nullptr) {
            api.conn_close(conn);
            api.conn_unref(conn);
        }
        return std::unexpected(std::move(detail));
    }
    api.error_free(&err);
    api.conn_set_exit_on_disconnect(conn, 0U);

    const auto seq = g_sni_instance_seq.fetch_add(1U, std::memory_order_relaxed) + 1U;
    const std::string service_name =
        "org.kde.StatusNotifierItem-" + std::to_string(::getpid()) + "-" +
        std::to_string(seq);

    api.error_init(&err);
    const int name_rc = api.bus_request_name(
        conn, service_name.c_str(), DbusApi::kNameFlagDoNotQueue, &err);
    if (api.error_is_set(&err) ||
        (name_rc != DbusApi::kRequestNameReplyPrimaryOwner &&
         name_rc != DbusApi::kRequestNameReplyAlreadyOwner)) {
        std::string detail =
            err.message != nullptr ? err.message : "failed to acquire SNI bus name";
        api.error_free(&err);
        api.conn_close(conn);
        api.conn_unref(conn);
        return std::unexpected(std::move(detail));
    }
    api.error_free(&err);

    auto impl = std::unique_ptr<SystemTrayStateImpl,
                                void (*)(SystemTrayStateImpl*) noexcept>(
        new SystemTrayStateImpl{.callbacks = std::move(callbacks),
                                .conn = conn,
                                .service_name = service_name},
        &destroy_system_tray);
    impl->last_state = poll_current_state(*impl);

    static const DbusApi::DBusObjectPathVTable sni_vtable{
        nullptr, &sni_message_handler, nullptr, nullptr, nullptr, nullptr};
    static const DbusApi::DBusObjectPathVTable menu_vtable{
        nullptr, &menu_message_handler, nullptr, nullptr, nullptr, nullptr};

    if (!api.conn_register_object_path(
            conn, "/StatusNotifierItem", &sni_vtable, impl.get())) {
        return std::unexpected("failed to register StatusNotifier D-Bus objects");
    }
    impl->sni_registered = true;
    if (!api.conn_register_object_path(
            conn, "/MenuBar", &menu_vtable, impl.get())) {
        return std::unexpected("failed to register StatusNotifier D-Bus objects");
    }
    impl->menu_registered = true;

    if (!api.conn_add_filter(
            conn, &watcher_filter_handler, impl.get(), nullptr)) {
        return std::unexpected("failed to watch for the StatusNotifierWatcher");
    }
    impl->filter_added = true;
    api.error_init(&err);
    api.bus_add_match(
        conn,
        "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',"
        "member='NameOwnerChanged',arg0='org.kde.StatusNotifierWatcher'",
        &err);
    if (api.error_is_set(&err)) {
        std::string detail = err.message != nullptr
                                 ? err.message
                                 : "failed to subscribe to D-Bus";
        api.error_free(&err);
        return std::unexpected(std::move(detail));
    }
    api.error_free(&err);

    // The match must be installed before the lookup to catch a late watcher.
    impl->watcher_present = watcher_has_owner(api, conn);
    impl->running.store(true, std::memory_order_release);

    try {
        impl->action_thread = std::thread([ptr = impl.get()] {
            action_worker_loop(*ptr);
        });
        impl->dbus_thread = std::thread([ptr = impl.get()] {
            dbus_loop(*ptr);
        });
    } catch (const std::exception& ex) {
        return std::unexpected(ex.what());
    }

    return SystemTrayHandle{.impl = std::move(impl)};
}

void refresh_system_tray(SystemTrayHandle& handle) noexcept {
    if (!is_system_tray_running(handle)) {
        return;
    }
    handle.impl->refresh_pending.store(true, std::memory_order_release);
}

void stop_system_tray(SystemTrayHandle& handle) noexcept {
    handle.impl.reset();
}

bool is_system_tray_running(const SystemTrayHandle& handle) noexcept {
    return handle.impl && handle.impl->running.load(std::memory_order_acquire);
}

bool is_system_tray_active(const SystemTrayHandle& handle) noexcept {
    return handle.impl && handle.impl->active.load(std::memory_order_acquire);
}

bool open_desktop_url(std::string_view url) noexcept {
    try {
        const std::string copy{url};
        return spawn_xdg_open(copy.c_str());
    } catch (...) {
        return false;
    }
}

bool open_desktop_folder(const std::filesystem::path& path) noexcept {
    try {
        if (path.empty()) {
            return false;
        }
        static_cast<void>(private_storage::ensure_directory(path));
        return spawn_xdg_open(path.c_str());
    } catch (...) {
        return false;
    }
}

bool open_desktop_log_file(const std::filesystem::path& log_path,
                           const std::filesystem::path& fallback_dir) noexcept {
    try {
        std::error_code ec;
        if (!log_path.empty() && std::filesystem::exists(log_path, ec)) {
            return spawn_xdg_open(log_path.c_str());
        }
        return open_desktop_folder(fallback_dir);
    } catch (...) {
        return false;
    }
}

} // namespace kasumi::platform
