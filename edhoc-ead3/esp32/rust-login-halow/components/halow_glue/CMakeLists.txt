# C glue for the Morse Micro HaLow driver (copied example helpers + zk_halow_* entry points).
idf_component_register(SRCS "halow_glue.c" "mm_app_common.c" "mm_app_loadconfig.c"
                       INCLUDE_DIRS "include" "."
                       PRIV_REQUIRES driver morselib mm_shims mmipal mmutils lwip bootloader_support)
target_compile_definitions(${COMPONENT_LIB} PRIVATE COUNTRY_CODE="US")

# HaLow network credentials from ~/.config/zkarche/halow.env (HALOW_SSID=..., HALOW_PASS=...), read at configure
# time so build order does not matter; they are never written to the source tree or printed. Without the file the
# firmware gets placeholders that cannot join any network (compile check only).
set(_halow_ssid "zkarche-unset")
set(_halow_pass "unset-unset")
set(_halow_env "$ENV{HOME}/.config/zkarche/halow.env")
if(EXISTS "${_halow_env}")
    file(STRINGS "${_halow_env}" _lines)
    foreach(_l IN LISTS _lines)
        if(_l MATCHES "^[ \t]*HALOW_SSID=[\"']?([^\"']*)[\"']?[ \t]*$")
            set(_halow_ssid "${CMAKE_MATCH_1}")
        elseif(_l MATCHES "^[ \t]*HALOW_PASS=[\"']?([^\"']*)[\"']?[ \t]*$")
            set(_halow_pass "${CMAKE_MATCH_1}")
        endif()
    endforeach()
endif()
set_source_files_properties(mm_app_loadconfig.c PROPERTIES
    COMPILE_DEFINITIONS "HALOW_SSID=\"${_halow_ssid}\";HALOW_PASSPHRASE=\"${_halow_pass}\"")
