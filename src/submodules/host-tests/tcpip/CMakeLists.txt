# PROJECT:     LiberNT host-native tests
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Drive the TCP handshake timer without a network or a system clock
# COPYRIGHT:   Copyright 2026 LiberNT

set(tcpip "${REACTOS_HOST_SOURCE_ROOT}/drivers/network/tcpip")
set(core "${tcpip}/lwip/src/core")
set(hook "${CMAKE_CURRENT_BINARY_DIR}/initial-rto.h")
host_extract("${hook}" SOURCE "${tcpip}/ip/lwip_glue/tcp.c" FUNCTIONS LibTCPInitialRto)

set(options "${tcpip}/include/lwip/lwipopts.h")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${options}")
file(STRINGS "${options}" timers REGEX "^#define (ETH_PAD_SIZE |MEM_ALIGNMENT |TCP_MSS |TCP_SND_QUEUELEN |TCP_TMR_INTERVAL |TCP_MAXRTX |TCP_SYNMAXRTX |LWIP_TCP_RTO_TIME |LWIP_HOOK_TCP_(INITIAL_RTO|ISN)\\()")
string(REPLACE ";" "\n" timers "${timers}")
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/lwipopts.h" CONTENT "${timers}\n")
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/arch/cc.h" CONTENT "")

add_executable(tcpip_initial_rto initial-rto.c "${hook}"
    isn-stub.c "${core}/tcp.c" "${core}/tcp_out.c" "${core}/tcp_recovery.c" "${core}/pbuf.c" "${core}/mem.c"
    "${core}/memp.c" "${core}/inet_chksum.c" "${core}/def.c")
target_include_directories(tcpip_initial_rto PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}" "${tcpip}/lwip/src/include")
target_compile_definitions(tcpip_initial_rto PRIVATE
    NO_SYS=1 SYS_LIGHTWEIGHT_PROT=0 LWIP_TIMERS=0 LWIP_SOCKET=0 LWIP_NETCONN=0
    MEM_LIBC_MALLOC=1 MEMP_MEM_MALLOC=1 LWIP_STATS=0
    LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS LWIP_HOOK_FILENAME="test-hooks.h")
target_compile_features(tcpip_initial_rto PRIVATE c_std_11)
add_test(NAME tcpip.initial_rto COMMAND tcpip_initial_rto)

set(timeout "${CMAKE_CURRENT_BINARY_DIR}/connect-timeout.h")
host_extract("${timeout}.tcp" SOURCE "${tcpip}/ip/transport/tcp/tcp.c" FUNCTIONS TCPTranslateError)
host_extract("${timeout}.event" SOURCE "${tcpip}/ip/transport/tcp/event.c" FUNCTIONS TCPFinEventHandler TCPConnectEventHandler)
host_extract("${timeout}.glue" SOURCE "${tcpip}/ip/lwip_glue/tcp.c" FUNCTIONS InternalErrorEventHandler)
host_extract("${timeout}.wfp" SOURCE "${tcpip}/ip/lwip_glue/wfpreceive.c" FUNCTIONS LibTCPWfpEndConnection)
file(GENERATE OUTPUT "${timeout}" CONTENT "#include \"connect-timeout.h.tcp\"\n#include \"connect-timeout.h.event\"\n#include \"connect-timeout.h.wfp\"\n#include \"connect-timeout.h.glue\"\n")
add_executable(tcpip_connect_timeout connect-timeout.c "${timeout}.tcp" "${timeout}.event" "${timeout}.wfp" "${timeout}.glue")
target_include_directories(tcpip_connect_timeout PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}" "${tcpip}/lwip/src/include")
target_compile_definitions(tcpip_connect_timeout PRIVATE NO_SYS=1 LWIP_TIMERS=0 LWIP_SOCKET=0 LWIP_NETCONN=0)
target_compile_features(tcpip_connect_timeout PRIVATE c_std_11)
add_test(NAME tcpip.connect_timeout COMMAND tcpip_connect_timeout)

set(glue "${CMAKE_CURRENT_BINARY_DIR}/wfp-glue-code.h")
host_extract("${glue}.receive" SOURCE "${tcpip}/ip/lwip_glue/wfpreceive.c"
    FUNCTIONS LibTCPWfpQueueReceive LibTCPWfpDetachEnded LibTCPWfpHoldReceiveFin LibTCPWfpEndConnection)
host_extract("${glue}.send" SOURCE "${tcpip}/ip/lwip_glue/wfpsend.c"
    FUNCTIONS LibTCPWfpEndSend LibTCPWfpLinger LibTCPPollSend LibTCPRetrySend)
host_extract("${glue}.tcp" SOURCE "${tcpip}/ip/lwip_glue/tcp.c"
    BLOCKS "typedef struct _TCP_WFP_INJECTION" "} TCP_WFP_INJECTION"
    FUNCTIONS LibTCPEmptyQueue LibTCPEnqueuePacket LibTCPRecvedChunked LibTCPRecvedDrainCredit LibTCPWfpActionStatus LibTCPWfpReceive
              LibTCPWfpCompleteInjection LibTCPWfpFlushInjections LibTCPAbortConnection LibTCPReceiveFin
              LibTCPWfpFinishSendDisconnect LibTCPWfpDrainInjections LibTCPWfpInjectReceive LibTCPWfpInjectCallback LibTCPWfpInjectStream
              InternalSendEventHandler InternalRecvEventHandler InternalErrorEventHandler LibTCPShutdownCallback LibTCPCloseCallback LibTCPSendCallback)
file(GENERATE OUTPUT "${glue}" CONTENT
    "#include \"wfp-glue-code.h.receive\"\n#include \"wfp-glue-code.h.send\"\n#include \"wfp-glue-code.h.tcp\"\n")
foreach(test held_receive held_send input_drop)
    string(REPLACE "_" "-" source ${test})
    add_executable(tcpip_${test} ${source}.c "${glue}.receive" "${glue}.send" "${glue}.tcp"
        isn-stub.c "${core}/tcp.c" "${core}/tcp_out.c" "${core}/tcp_recovery.c" "${core}/pbuf.c" "${core}/mem.c"
        "${core}/memp.c" "${core}/inet_chksum.c" "${core}/def.c")
    target_include_directories(tcpip_${test} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}" "${tcpip}/lwip/src/include")
    target_compile_definitions(tcpip_${test} PRIVATE
        __LIBERNT__=1 NO_SYS=1 SYS_LIGHTWEIGHT_PROT=0 LWIP_TIMERS=0 LWIP_SOCKET=0 LWIP_NETCONN=0
        MEM_LIBC_MALLOC=1 MEMP_MEM_MALLOC=1 LWIP_STATS=0
        LWIP_WND_SCALE=1 TCP_RCV_SCALE=4 "TCP_WND=(512*1024)"
        LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS LWIP_HOOK_FILENAME="test-hooks.h")
    target_compile_features(tcpip_${test} PRIVATE c_std_11)
    target_compile_options(tcpip_${test} PRIVATE -g -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(tcpip_${test} PRIVATE -fsanitize=address,undefined -Wl,--wrap=malloc)
    add_test(NAME tcpip.${test} COMMAND tcpip_${test})
endforeach()
target_sources(tcpip_input_drop PRIVATE "${core}/tcp_in.c")
target_compile_definitions(tcpip_input_drop PRIVATE
    REAL_TCP_INPUT=1 CHECKSUM_CHECK_TCP=0)

set(route "${CMAKE_CURRENT_BINARY_DIR}/route-create.h")
host_extract("${route}.router" SOURCE "${tcpip}/ip/network/router.c" FUNCTIONS RouterCreateRoute)
host_extract("${route}.info" SOURCE "${tcpip}/tcpip/ninfo.c" FUNCTIONS InfoTdiSetRoute)
file(GENERATE OUTPUT "${route}" CONTENT "#include \"route-create.h.router\"\n#include \"route-create.h.info\"\n")
add_executable(tcpip_route_create route-create.c "${route}.router" "${route}.info")
target_include_directories(tcpip_route_create PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_features(tcpip_route_create PRIVATE c_std_11)
add_test(NAME tcpip.route_create COMMAND tcpip_route_create)

set(select "${CMAKE_CURRENT_BINARY_DIR}/route-select.h")
host_extract("${select}" SOURCE "${tcpip}/ip/network/router.c" FUNCTIONS RouterFindRoute RouteGetRouteToDestination RouterGetRoute)
add_executable(tcpip_route_select route-select.c "${select}")
target_include_directories(tcpip_route_select PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_features(tcpip_route_select PRIVATE c_std_11)
add_test(NAME tcpip.route_select COMMAND tcpip_route_select)

set(destination "${CMAKE_CURRENT_BINARY_DIR}/loopback-destination.h")
host_extract("${destination}" SOURCE "${tcpip}/ip/network/interface.c" FUNCTIONS IPv4AcceptDestination)
add_executable(tcpip_loopback_destination loopback-destination.c "${destination}")
target_include_directories(tcpip_loopback_destination PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_features(tcpip_loopback_destination PRIVATE c_std_11)
add_test(NAME tcpip.loopback_destination COMMAND tcpip_loopback_destination)
set(stats "${CMAKE_CURRENT_BINARY_DIR}/interface-stats.h")
host_extract("${stats}" SOURCE "${tcpip}/include/ip.h"
    BLOCKS "typedef struct _SEND_RECV_STATS" "} SEND_RECV_STATS")
add_executable(tcpip_octets octets.c "${stats}")
target_include_directories(tcpip_octets PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME tcpip.octets COMMAND tcpip_octets)

set(batch "${CMAKE_CURRENT_BINARY_DIR}/send-batch.h")
host_extract("${batch}.lan" SOURCE "${tcpip}/datalink/lan.c"
    BLOCKS "#define LAN_BATCH_FRAMES" "static PKTHREAD volatile LanBatchThread"
    FUNCTIONS LANFlushSends LANBeginBatch LANEndBatch LANSendFrame GetPacketTypeFromHeaderBuffer)
host_extract("${batch}.core" SOURCE "${tcpip}/ip/lwip_glue/sys_arch.c"
    FUNCTIONS LibTCPCoreHeld LibTCPLockCore LibTCPUnlockCore)
file(GENERATE OUTPUT "${batch}" CONTENT "#include \"send-batch.h.lan\"\n#include \"send-batch.h.core\"\n")
add_executable(tcpip_send_batch send-batch.c "${batch}.lan" "${batch}.core")
target_include_directories(tcpip_send_batch PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_features(tcpip_send_batch PRIVATE c_std_11)
add_test(NAME tcpip.send_batch COMMAND tcpip_send_batch)

add_executable(tcpip_recovery recovery.c
    isn-stub.c "${core}/tcp.c" "${core}/tcp_in.c" "${core}/tcp_out.c" "${core}/tcp_recovery.c" "${core}/pbuf.c" "${core}/mem.c"
    "${core}/memp.c" "${core}/inet_chksum.c" "${core}/def.c")
target_include_directories(tcpip_recovery PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}" "${tcpip}/lwip/src/include")
target_compile_definitions(tcpip_recovery PRIVATE
    __LIBERNT__=1 NO_SYS=1 SYS_LIGHTWEIGHT_PROT=0 LWIP_TIMERS=0 LWIP_SOCKET=0 LWIP_NETCONN=0
    MEM_LIBC_MALLOC=1 MEMP_MEM_MALLOC=1 LWIP_STATS=0 LWIP_TCP_SACK_OUT=1 LWIP_WND_SCALE=1 TCP_RCV_SCALE=8
    "TCP_WND=(512*1024)" "TCP_SND_BUF=(512*1024)" TCP_SNDLOWAT=32768 TCP_SNDQUEUELOWAT=64
    CHECKSUM_CHECK_TCP=0 LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS
    LWIP_HOOK_FILENAME="test-hooks.h")
target_compile_options(tcpip_recovery PRIVATE -g -fsanitize=address,undefined -fno-omit-frame-pointer
    -include "${CMAKE_CURRENT_SOURCE_DIR}/recovery-clock.h")
target_link_options(tcpip_recovery PRIVATE -fsanitize=address,undefined)
target_compile_features(tcpip_recovery PRIVATE c_std_11)
add_test(NAME tcpip.recovery COMMAND tcpip_recovery)

set(ports "${CMAKE_CURRENT_BINARY_DIR}/ports.h")
host_extract("${ports}.set" SOURCE "${tcpip}/include/ports.h"
    BLOCKS "#define DYNAMIC_PORT_FIRST" "} PORT_SET, *PPORT_SET;")
host_extract("${ports}.code" SOURCE "${tcpip}/ip/network/ports.c"
    BLOCKS "#define RELEASED_BYTES" "#define RELEASED_BYTES"
    FUNCTIONS PortsSetQuietTime PortsExpireReleased PortsReleasedLately DeallocatePort AllocatePort
              RandomPortOffset AllocatePortFromRange AllocatePortFromRangeExcluding)
file(GENERATE OUTPUT "${ports}" CONTENT "#include \"ports.h.set\"\n#include \"ports.h.code\"\n")
add_executable(tcpip_ports ports.c "${ports}.set" "${ports}.code")
target_include_directories(tcpip_ports PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME tcpip.ports COMMAND tcpip_ports)

set(isn "${CMAKE_CURRENT_BINARY_DIR}/isn-code.h")
host_extract("${isn}" SOURCE "${tcpip}/ip/lwip_glue/isn.c"
    BLOCKS "static ULONG64 LibTCPIsnKey[2];" "static ULONG64 LibTCPIsnKey[2];"
    FUNCTIONS LibTCPReadWord LibTCPSipRounds LibTCPSipHash LibTCPInitializeIsn LibTCPInitialSequence)
host_extract("${isn}.lwip" SOURCE "${core}/tcp.c" FUNCTIONS tcp_next_iss)
add_executable(tcpip_isn isn.c "${isn}" "${isn}.lwip")
target_include_directories(tcpip_isn PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}" "${tcpip}/lwip/src/include")
target_compile_definitions(tcpip_isn PRIVATE NO_SYS=1 SYS_LIGHTWEIGHT_PROT=0 LWIP_TIMERS=0 LWIP_SOCKET=0 LWIP_NETCONN=0
    LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS)
add_test(NAME tcpip.isn COMMAND tcpip_isn)

set(relink "${CMAKE_CURRENT_BINARY_DIR}/relink-code.h")
host_extract("${relink}.types" SOURCE "${tcpip}/include/ip.h"
    BLOCKS "typedef struct _IP_NTE {" "} IP_NTE, *PIP_NTE;")
host_extract("${relink}.address" SOURCE "${tcpip}/ip/network/interface.c"
    BLOCKS "#define NTE_DAD_INTERVAL" "#define NTE_DAD_BATCH"
    FUNCTIONS NteRefreshInterface GetInterfaceConnectionStatus IsInterfaceOperational NteDadTimeout NteDadConflict NteDadRestart IPQueryAddressV4)
host_extract("${relink}.lan" SOURCE "${tcpip}/datalink/lan.c" FUNCTIONS ReconfigureAdapter)
file(GENERATE OUTPUT "${relink}" CONTENT
    "#include \"relink-code.h.types\"\n#include \"relink-code.h.address\"\n#include \"relink-code.h.lan\"\n")
add_executable(tcpip_relink relink.c "${relink}.types" "${relink}.address" "${relink}.lan")
target_include_directories(tcpip_relink PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME tcpip.relink COMMAND tcpip_relink)

host_extract("${CMAKE_CURRENT_BINARY_DIR}/early-link-code.h" SOURCE "${tcpip}/datalink/lan.c"
    FUNCTIONS LanQueueState LanStatus ProtocolStatusEx LanAttachInterface BindAdapter)
add_executable(tcpip_early_link early-link.c "${CMAKE_CURRENT_BINARY_DIR}/early-link-code.h")
target_include_directories(tcpip_early_link PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME tcpip.early_link COMMAND tcpip_early_link)

set(raw_wfp "${CMAKE_CURRENT_BINARY_DIR}/raw-wfp")
file(MAKE_DIRECTORY "${raw_wfp}")
host_extract("${raw_wfp}/raw_wfp_icmp.h" SOURCE "${tcpip}/include/icmp.h"
    BLOCKS "#pragma pack(push" "#define ICMP_TYPE_ROUTER_SOLICIT")
host_extract("${raw_wfp}/raw_wfp_functions.h" SOURCE "${tcpip}/ip/transport/rawip/rawwfp.c"
    FUNCTIONS RawIpFindFlow RawIpClassify)
add_executable(tcpip_raw_wfp raw-wfp.c "${raw_wfp}/raw_wfp_icmp.h" "${raw_wfp}/raw_wfp_functions.h")
target_include_directories(tcpip_raw_wfp PRIVATE "${raw_wfp}")
add_test(NAME tcpip.raw_wfp COMMAND tcpip_raw_wfp)

set(lwip_ip6 "${core}/def.c" "${core}/inet_chksum.c" "${core}/mem.c" "${core}/memp.c" "${core}/netif.c" "${core}/pbuf.c"
    "${core}/raw.c" "${core}/ip.c" "${core}/stats.c" "${core}/ipv4/ip4.c" "${core}/ipv4/ip4_addr.c")
foreach(file icmp6 ip6 ip6_addr mld6 nd6)
    list(APPEND lwip_ip6 "${core}/ipv6/${file}.c")
endforeach()
host_c_test(NAME tcpip.ip6_router SOURCE t_ip6_router.c COMPONENT tcpip
    DEFINES _POSIX_C_SOURCE=200809L # without the BSD types of the host, which tdiinfo.h declares too
    SOURCES ${lwip_ip6})
