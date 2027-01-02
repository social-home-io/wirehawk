#include "gateway/wsgi.hpp"  // first: includes Python.h

#include <nanobind/stl/optional.h>
#include <nanobind/stl/shared_ptr.h>
#include <nanobind/stl/string.h>

#include <memory>
#include <stdexcept>
#include <utility>

#include "bind_common.hpp"
#include "gateway/cgi.hpp"
#include "gateway/response_head.hpp"

namespace whpy {

namespace {

using ExPtr = std::shared_ptr<wh::Exchange>;

nb::object checked(PyObject* owned) {
  if (!owned) throw nb::python_error();
  return nb::steal(owned);
}

PyObject* name(const char* text) {
  PyObject* s = PyUnicode_InternFromString(text);
  if (!s) throw nb::python_error();
  return s;
}

// The `start_response` of one WSGI request.
struct StartResponse {
  nb::object call;  // what `exchange_type` is made with
  nb::object type;  // the Python class for all that is not done here
  nb::object exchange =
      nb::none();  // one of that class, if it was needed. It refers to this: run() and serve() drop it.
  std::optional<ResponseHead> head = std::nullopt;
  bool started = false;  // it was called, if only with what can't be sent
  bool sent = false;     // the head went out
  bool over = false;

  nb::object start(nb::handle self, nb::str status, nb::handle headers, nb::handle exc_info) {
    if (!exc_info.is_none()) {
      if (sent) {  // too late for another response: the application's error ends the request
        nb::object error = nb::borrow(exc_info[1]);
        error = error.attr("with_traceback")(exc_info[2]);
        PyErr_SetRaisedException(error.release().ptr());
        throw nb::python_error();
      }
    } else if (started) {
      throw std::runtime_error("the WSGI application called start_response() twice without exc_info");
    }
    started = true;
    head.reset();
    head = ResponseHead::parse(to_str(status), headers);
    static PyObject* const write = name("write");
    return checked(PyObject_GetAttr(self.ptr(), write));
  }

  nb::object made(nb::handle self) {
    if (over) throw std::runtime_error("the WSGI application went on after its request");
    if (!exchange.is_valid() || exchange.is_none()) exchange = type(call, self);
    return exchange;
  }
};

// close() of an application's iterable, if it has one. Errors are for the log.
void close_result(nb::handle result, nb::handle type) {
  static PyObject* const close = name("close");
  if (PyList_CheckExact(result.ptr()) || PyTuple_CheckExact(result.ptr())) return;
  PyObject* method = PyObject_GetAttr(result.ptr(), close);
  if (!method) {
    if (!PyErr_ExceptionMatches(PyExc_AttributeError)) throw nb::python_error();
    PyErr_Clear();
    return;
  }
  PyObject* done = PyObject_CallNoArgs(method);
  Py_DECREF(method);
  if (done) {
    Py_DECREF(done);
    return;
  }
  if (!PyErr_ExceptionMatches(PyExc_Exception)) throw nb::python_error();
  nb::object error = nb::steal(PyErr_GetRaisedException());
  type.attr("close_failed")(error);
}

// The next chunk; an invalid object at the end.
nb::object next_chunk(nb::handle chunks) {
  PyObject* chunk = PyIter_Next(chunks.ptr());
  if (!chunk && PyErr_Occurred()) throw nb::python_error();
  return nb::steal(chunk);
}

bool is_empty(nb::handle chunk) { return PyBytes_Check(chunk.ptr()) && PyBytes_Size(chunk.ptr()) == 0; }

// The response of a request whose application returned `result`. True: it was sent as a whole. Otherwise `chunk` and
// `chunks` are what was taken from the application and what is left of it.
bool respond_whole(wh::Exchange& ex, StartResponse& start, nb::handle result, nb::object& chunk, nb::object& chunks) {
  const bool whole = (PyList_CheckExact(result.ptr()) && PyList_Size(result.ptr()) == 1) ||
                     (PyTuple_CheckExact(result.ptr()) && PyTuple_Size(result.ptr()) == 1);
  chunks = checked(PyObject_GetIter(result.ptr()));
  do {  // an application may call start_response() as late as for its first bytes
    chunk = next_chunk(chunks);
  } while (chunk.is_valid() && is_empty(chunk) && start.exchange.is_none());
  if (!start.exchange.is_none() || !start.head || ex.head.method == "HEAD") return false;
  const ResponseHead& head = *start.head;
  if (head.status == 204 || head.status == 304) return false;
  Py_ssize_t size = 0;
  if (chunk.is_valid()) {
    if (!PyBytes_Check(chunk.ptr())) return false;
    size = PyBytes_Size(chunk.ptr());
  }
  if (head.length ? *head.length != size : chunk.is_valid() && !whole) return false;
  start.sent = true;
  if (!respond_head(ex, head, chunk.is_valid() ? to_payload(chunk) : wh::Payload())) {
    throw std::runtime_error("the request was answered already");
  }
  return true;
}

// The usual course of a WSGI request: a body that is here, and a complete response. NotImplemented: nothing was
// done, as the body isn't; `type` has to do it all. It also has the rest of every response that comes in pieces or
// isn't what it says: what this returns is that of its finish().
nb::object serve_wsgi(ExPtr ex, nb::callable app, nb::dict common, size_t prefix, nb::object call, nb::object type) {
  const bool body = has_body(*ex);
  if (body) {
    const auto limit = ex->body_limit();
    if (ex->collecting() || !ex->body_complete || (limit && ex->body.size() > limit)) {
      return nb::borrow(Py_NotImplemented);
    }
    if (ex->commit_body_limit()) {
      ex->reject_body();
      raise_error(wh::Error::make(wh::ErrorKind::too_large, "request body too large"));
    }
    ex->body_taken();
  }
  static PyObject* const url_scheme = name("wsgi.url_scheme");
  static PyObject* const input = name("wsgi.input");
  static PyObject* const errors = name("wsgi.errors");
  static PyObject* const content_length = name("CONTENT_LENGTH");
  static PyObject* const bytes_io = nb::object(nb::module_::import_("io").attr("BytesIO")).release().ptr();
  const auto set = [](nb::dict& d, PyObject* key, nb::handle value) {
    if (PyDict_SetItem(d.ptr(), key, value.ptr())) throw nb::python_error();
  };
  nb::dict environ = nb::steal<nb::dict>(checked(PyDict_Copy(common.ptr())).release());
  const bool https = ex->head.scheme == "https";
  static PyObject* const schemes[] = {name("http"), name("https")};
  set(environ, url_scheme, schemes[https]);
  cgi_variables(cgi_request(*ex, ex->head.headers), environ, prefix, ex->head.scheme);
  if (nb::handle err = PySys_GetObject("stderr"); err.is_valid()) set(environ, errors, err);
  if (body) {
    if (!PyDict_Contains(environ.ptr(), content_length)) {
      set(environ, content_length, nb::str(std::to_string(ex->body.size()).c_str()));
    }
    nb::bytes data(ex->body.data(), ex->body.size());
    std::string().swap(ex->body);
    set(environ, input, checked(PyObject_CallFunctionObjArgs(bytes_io, data.ptr(), nullptr)));
  } else {
    set(environ, input, checked(PyObject_CallNoArgs(bytes_io)));
  }

  nb::object self = nb::cast(StartResponse{.call = call, .type = type});
  StartResponse& start = nb::cast<StartResponse&>(self);
  struct Over {
    StartResponse& start;
    ~Over() {
      start.over = true;
      start.exchange = nb::none();
      start.call = nb::none();
    }
  } over{start};
  nb::object result = checked(PyObject_CallFunctionObjArgs(app.ptr(), environ.ptr(), self.ptr(), nullptr));
  nb::object chunk;
  nb::object chunks;
  bool whole = false;
  try {
    whole = respond_whole(*ex, start, result, chunk, chunks);
  } catch (nb::python_error&) {  // it holds the error: close() runs without one
    close_result(result, type);
    throw;
  } catch (const std::exception&) {
    close_result(result, type);
    throw;
  }
  if (whole) {
    close_result(result, type);
    return nb::none();
  }
  return start.made(self).attr("finish")(result, chunk.is_valid() ? chunk : nb::bytes("", 0), chunks);
}

}  // namespace

void bind_wsgi(nb::module_& m) {
  nb::class_<StartResponse>(m, "StartResponse", "The `start_response` of a WSGI request.")
      .def(
          "__init__",
          [](StartResponse* self, nb::object call, nb::object exchange) {
            new (self) StartResponse{.call = std::move(call), .type = nb::none(), .exchange = std::move(exchange)};
          },
          nb::arg("call"), nb::arg("exchange"))
      .def(
          "__call__",
          [](nb::handle self, nb::str status, nb::handle headers, nb::handle exc_info) {
            return nb::cast<StartResponse&>(self).start(self, std::move(status), headers, exc_info);
          },
          nb::arg("status"), nb::arg("headers"), nb::arg("exc_info") = nb::none(),
          nb::sig("def __call__(self, status: str, headers: " WH_HEADERS
                  ", exc_info: object = None) -> collections.abc.Callable[[bytes], object]"))
      .def(
          "write",
          [](nb::handle self, nb::handle data) { nb::cast<StartResponse&>(self).made(self).attr("write")(data); },
          nb::arg("data"), nb::sig("def write(self, data: bytes) -> None"))
      .def_prop_ro(
          "head", [](const StartResponse& s) -> const ResponseHead* { return s.head ? &*s.head : nullptr; },
          nb::rv_policy::copy, nb::sig("def head(self) -> ResponseHead | None"))
      .def_rw("sent", &StartResponse::sent, "Whether the head went out.")
      .def(
          "end",
          [](StartResponse& s) {
            s.over = true;
            s.exchange = nb::none();
            s.call = nb::none();
          },
          "The request is over.");
  m.def("serve_wsgi", &serve_wsgi, nb::arg("exchange"), nb::arg("app"), nb::arg("common"), nb::arg("prefix"),
        nb::arg("call"), nb::arg("exchange_type"),
        nb::sig("def serve_wsgi(exchange: Exchange, app: collections.abc.Callable[..., typing.Any], "
                "common: dict[str, typing.Any], prefix: int, call: object, exchange_type: type) -> typing.Any"),
        "Serve a request of a WSGI application. NotImplemented: its body isn't here, nothing was done. Otherwise "
        "the result of `exchange_type(call, start_response).finish(result, chunk, chunks)`, or None if the whole "
        "response was sent here, as most are.");
}

}  // namespace whpy
