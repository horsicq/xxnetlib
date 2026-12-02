# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT

# An invalid URL makes these checks independent of network availability.
# Valid options reach URL parsing (exit 1). Invalid options fail earlier (exit 3).
function(check_exit expected)
    execute_process(COMMAND "${XXNET}" ${ARGN} invalid-url
        RESULT_VARIABLE actual ERROR_VARIABLE message)
    if(NOT "${actual}" STREQUAL "${expected}")
        message(FATAL_ERROR "${ARGN} returned ${actual}, expected ${expected}. ${message}")
    endif()
endfunction()

check_exit(1 --timeout 0)
check_exit(1 -L 4294967295)
check_exit(3 --timeout 10ms)
check_exit(3 --timeout 4294967296)
check_exit(3 -L -1)
check_exit(3 --bearer "invalid\ntoken")
