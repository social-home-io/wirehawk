// Packaging stub of wirehawk.plugins.snitun._native: it builds against CPython's
// limited API and imports, and has no content. The connector replaces this file.

#include <Python.h>

// The connector interface goes here:
//
//   #include <wirehawk/connector.h>
//
// CMakeLists.txt puts the include directory that wirehawk-core ships on the
// include path of this target (WIREHAWK_CORE_INCLUDE_DIR).

namespace {

PyModuleDef_Slot module_slots[] = {
    {0, nullptr},
};

PyModuleDef module_def = {
    PyModuleDef_HEAD_INIT,
    "_native",                                         // m_name
    "Native part of wirehawk.plugins.snitun (stub).",  // m_doc
    0,                                                 // m_size
    nullptr,                                           // m_methods
    module_slots,                                      // m_slots
    nullptr,                                           // m_traverse
    nullptr,                                           // m_clear
    nullptr,                                           // m_free
};

}  // namespace

PyMODINIT_FUNC PyInit__native(void) { return PyModuleDef_Init(&module_def); }
