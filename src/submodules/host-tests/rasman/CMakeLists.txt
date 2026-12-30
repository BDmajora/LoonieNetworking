set(RASMAN_SOURCE ${REACTOS_HOST_SOURCE_ROOT}/base/services/rasman)
set(CRYPTLIB_SOURCE ${REACTOS_HOST_SOURCE_ROOT}/sdk/lib/cryptlib)

# The sources take their own directory first for "rasman.h", so they are built from copies beside the host one
foreach(FILE_NAME ppp.h ppp.c mschap.c eap.c ipsec.h ikemsg.c)
    configure_file(${RASMAN_SOURCE}/${FILE_NAME} ${CMAKE_CURRENT_BINARY_DIR}/${FILE_NAME} COPYONLY)
endforeach()
foreach(FILE_NAME md4 md5 sha1 rc4 util)
    configure_file(${CRYPTLIB_SOURCE}/${FILE_NAME}.c ${CMAKE_CURRENT_BINARY_DIR}/${FILE_NAME}.c COPYONLY)
    configure_file(${CRYPTLIB_SOURCE}/${FILE_NAME}.h ${CMAKE_CURRENT_BINARY_DIR}/${FILE_NAME}.h COPYONLY)
endforeach()
configure_file(${CRYPTLIB_SOURCE}/des.c ${CMAKE_CURRENT_BINARY_DIR}/des.c COPYONLY)
configure_file(${CRYPTLIB_SOURCE}/tomcrypt.h ${CMAKE_CURRENT_BINARY_DIR}/tomcrypt.h COPYONLY)
configure_file(rasman.h ${CMAKE_CURRENT_BINARY_DIR}/rasman.h COPYONLY)
foreach(FILE_NAME ntdef.h basetsd.h)
    file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/${FILE_NAME} "#include \"rasman.h\"\n")
endforeach()
configure_file(${REACTOS_HOST_SOURCE_ROOT}/sdk/include/psdk/raserror.h ${CMAKE_CURRENT_BINARY_DIR}/ras_errors.h COPYONLY)

add_executable(rasman_ppp t_ppp.c ${CMAKE_CURRENT_BINARY_DIR}/ppp.c ${CMAKE_CURRENT_BINARY_DIR}/mschap.c ${CMAKE_CURRENT_BINARY_DIR}/eap.c
    ${CMAKE_CURRENT_BINARY_DIR}/md4.c ${CMAKE_CURRENT_BINARY_DIR}/md5.c ${CMAKE_CURRENT_BINARY_DIR}/sha1.c ${CMAKE_CURRENT_BINARY_DIR}/rc4.c ${CMAKE_CURRENT_BINARY_DIR}/des.c
    ${CMAKE_CURRENT_BINARY_DIR}/util.c)
target_compile_options(rasman_ppp PRIVATE -std=gnu11 -g -Wall -Wno-unused-function -Wno-parentheses -Wno-unknown-pragmas -fsanitize=address,undefined -fno-sanitize=alignment -include ${CMAKE_CURRENT_BINARY_DIR}/rasman.h)
target_link_options(rasman_ppp PRIVATE -fsanitize=address,undefined)
target_include_directories(rasman_ppp PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
add_test(NAME rasman.ppp COMMAND rasman_ppp)

add_executable(rasman_ikemsg t_ikemsg.c ${CMAKE_CURRENT_BINARY_DIR}/ikemsg.c)
target_compile_options(rasman_ikemsg PRIVATE -std=gnu11 -g -Wall -Wno-unused-function -Wno-parentheses -Wno-unknown-pragmas -fsanitize=address,undefined -include ${CMAKE_CURRENT_BINARY_DIR}/rasman.h)
target_link_options(rasman_ikemsg PRIVATE -fsanitize=address,undefined)
target_include_directories(rasman_ikemsg PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
add_test(NAME rasman.ikemsg COMMAND rasman_ikemsg)
