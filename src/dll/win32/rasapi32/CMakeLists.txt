
include_directories(${REACTOS_SOURCE_DIR}/sdk/include/libernt/idl)
add_rpc_files(client ${REACTOS_SOURCE_DIR}/sdk/include/libernt/idl/rasman.idl)
spec2def(rasapi32.dll rasapi32.spec ADD_IMPORTLIB)

list(APPEND SOURCE
    ansi.c
    client.c
    dial.c
    entries.c
    misc.c
    phonebook.c)

add_library(rasapi32 MODULE
    ${SOURCE}
    rasapi32.rc
    ${CMAKE_CURRENT_BINARY_DIR}/rasman_c.c
    ${CMAKE_CURRENT_BINARY_DIR}/rasapi32_stubs.c
    ${CMAKE_CURRENT_BINARY_DIR}/rasapi32.def)

set_module_type(rasapi32 win32dll UNICODE)
target_link_libraries(rasapi32 ${PSEH_LIB})
add_delay_importlibs(rasapi32 shell32)
add_importlibs(rasapi32 ole32 rpcrt4 advapi32 user32 msvcrt kernel32 ntdll)
add_cd_file(TARGET rasapi32 DESTINATION reactos/system32 FOR all)
