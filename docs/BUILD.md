# Building xxnetlib

Requires CMake 3.20+, a C11 compiler and sibling `xxfclib` and `cdisasm`
source trees. HTTPS uses WinHTTP on Windows or libcurl loaded at runtime
on Linux/macOS; the built-in TCP backend supports HTTP only.

Run from the `xxnetlib` directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Set `XXNETLIB_XXFCLIB_SOURCE_DIR` for a different xxfclib location.
The standalone build includes `xxnet` and local tests.
`-DXXNETLIB_ONLINE_TESTS=ON` enables internet tests.
Link CMake applications with `xxnetlib::xxnetlib`.

See the [README](../README.md) for usage.
