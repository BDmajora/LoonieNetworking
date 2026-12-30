
include_directories(
    ${REACTOS_SOURCE_DIR}/sdk/include/libernt/idl
    ${REACTOS_SOURCE_DIR}/sdk/lib/cryptlib)
add_rpc_files(server ${REACTOS_SOURCE_DIR}/sdk/include/libernt/idl/rasman.idl)
spec2def(rasmans.dll rasmans.spec)

list(APPEND SOURCE
    connection.c
    crypto.c
    eap.c
    ikemsg.c
    ikev1.c
    ikev2.c
    l2tp.c
    ipsec.c
    machine.c
    mschap.c
    ppp.c
    pptp.c
    secret.c
    service.c
    socket.c
    sstp.c
    tls.c
    tunnel.c)

add_library(rasmans MODULE
    ${SOURCE}
    rasmans.rc
    ${CMAKE_CURRENT_BINARY_DIR}/rasman_s.c
    ${CMAKE_CURRENT_BINARY_DIR}/rasmans.def)

set_module_type(rasmans win32dll UNICODE)
target_link_libraries(rasmans cryptlib ${PSEH_LIB})
add_importlibs(rasmans ws2_32 iphlpapi setupapi newdev secur32 crypt32 ncrypt bcrypt ole32 rpcrt4 advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET rasmans DESTINATION reactos/system32 FOR all)
