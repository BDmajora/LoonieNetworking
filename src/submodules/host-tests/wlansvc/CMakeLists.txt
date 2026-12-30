# PROJECT:     LiberNT host-native tests
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     WLAN service host-test build configuration
# COPYRIGHT:   Copyright 2026 LiberNT

host_c_test(NAME wlansvc.client_handles SOURCE t_client_handles.c COMPONENT wlansvc)
host_c_test(NAME wlansvc.profilexml SOURCE t_profilexml.c COMPONENT wlansvc)
host_c_test(NAME wlansvc.sleep SOURCE t_sleep.c COMPONENT wlansvc)
