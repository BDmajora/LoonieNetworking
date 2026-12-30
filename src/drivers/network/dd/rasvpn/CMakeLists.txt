
add_definitions(
    -DNDIS620_MINIPORT
    -DNDIS_MINIPORT_DRIVER
    -DNDIS_LEGACY_DRIVER=0)

list(APPEND SOURCE
    queue.c
    rasvpn.c)

add_library(rasvpn MODULE ${SOURCE} rasvpn.rc)
set_module_type(rasvpn kernelmodedriver)
add_importlibs(rasvpn ndis ntoskrnl hal)
add_cd_file(TARGET rasvpn DESTINATION reactos/system32/drivers NO_CAB FOR all)
add_driver_inf(rasvpn netrasvpn.inf)
