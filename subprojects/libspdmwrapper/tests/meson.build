gtest_dep = dependency('gtest', main: true, disabler: true, required: false)
gmock_dep = dependency('gmock', disabler: true, required: false)
if not gtest_dep.found() or not gmock_dep.found()
    gtest_proj = import('cmake').subproject('googletest', required: true)
    gtest_dep = declare_dependency(
            dependencies: [
                dependency('threads'),
                gtest_proj.dependency('gtest'),
                gtest_proj.dependency('gtest_main'),
            ]
        )
        gmock_dep = gtest_proj.dependency('gmock')
endif


fs = import('fs')
test_support_srcs = []
test_include_dirs = [ libspdmwrapper_incdir ]
if fs.is_file('../../../third_party/debuglib/debuglib.c')
  test_support_srcs = files(
    '../../../third_party/debuglib/debuglib.c',
    '../../../third_party/debuglib/libspdm_com_support.c',
    '../../../third_party/spdm_device_secret_lib_sample/lib.c',
  )
  test_include_dirs += include_directories(
    '../../../third_party',
    '../../../third_party/spdm_device_secret_lib_sample',
  )
endif

tests = [
  'transport/doe_discovery',
  'transport/mctp_transport_test',
  'cert/spdm_cert_wrapper_test',
]

foreach t : tests
  test(t, executable(t.underscorify(), [t + '.cpp', test_support_srcs],
                     implicit_include_directories: false,
                     include_directories: test_include_dirs,
                     c_args: ['-Wno-sign-compare', '-Wno-unused-parameter'],
                     dependencies: [
                         libspdmwrapper_dep,
                         libspdmwrapper_ext_dep,
                         gtest_dep,
                         gmock_dep],
                     install : true),
       workdir: meson.current_source_dir())
endforeach
