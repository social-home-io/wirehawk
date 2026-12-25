"""Print the include directory of the installed wirehawk-core, or nothing if it ships none.

CMakeLists.txt runs this with the interpreter of the build. The directory is
``wirehawk/include`` among the installed files of the distribution; asking the
distribution works for a wheel and for an editable install, and doesn't import
wirehawk.
"""

from __future__ import annotations

from importlib.metadata import files

for entry in files("wirehawk-core") or ():
    if entry.parts[:2] == ("wirehawk", "include"):
        located = entry.locate()
        print(located.parents[len(entry.parts) - 3].as_posix())
        break
