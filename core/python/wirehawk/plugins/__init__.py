"""Connector plugins: every ``wirehawk.plugins.<name>`` comes from its own distribution.

``wirehawk-core`` owns this file. A plugin ships only its own folder,
``wirehawk/plugins/<name>/``, and never this file: two distributions that both
installed it would overwrite each other's copy. ``plugin_connector/README.md``
in the repository has the rules for plugin authors.
"""

from __future__ import annotations

from pkgutil import extend_path

__path__ = extend_path(__path__, __name__)
