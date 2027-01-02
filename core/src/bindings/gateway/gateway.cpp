// Applications with another interface than the server's own: each has a file here, next to what they share.
#include "gateway/response_head.hpp"  // first: includes Python.h
#include "gateway/wsgi.hpp"

namespace whpy {

void init_gateway(nb::module_& m);

void init_gateway(nb::module_& m) {
  bind_response_head(m);
  bind_wsgi(m);
}

}  // namespace whpy
