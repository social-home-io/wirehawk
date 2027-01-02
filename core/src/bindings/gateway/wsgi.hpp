// The usual course of a WSGI request (PEP 3333). The package wirehawk-wsgi has the rest.
#pragma once

#include "pyutil.hpp"  // first: includes Python.h

namespace whpy {

void bind_wsgi(nanobind::module_& m);

}  // namespace whpy
