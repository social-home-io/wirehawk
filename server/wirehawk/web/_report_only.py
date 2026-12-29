"""The policies that only report what they would refuse (``ServerConfig.report_only``)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from wirehawk import _core

from ._running import RunningRequests
from .config import SecurityPolicy, ServerConfig, native_hosts
from .cross_site import CrossSite, CrossSiteConfig
from .routing import MatchInfo, RouteMatch
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit

if TYPE_CHECKING:
    from .request import Request

__all__ = ["ReportOnly"]

log = logging.getLogger("wirehawk.web")


class ReportOnly:
    """Checks a request that all enforced policies let pass, and reports each policy that would refuse it."""

    __slots__ = ("cross_site", "hosts", "running")

    def __init__(
        self, config: ServerConfig, cross_site: CrossSiteConfig | None, running: RunningRequests | None
    ) -> None:
        policies = config.report_only
        #: Those of the policies that are only reported; None: enforced elsewhere, or not set.
        self.hosts = (
            _core.HostList(native_hosts(config.allowed_hosts)) if SecurityPolicy.ALLOWED_HOSTS in policies else None
        )
        self.cross_site = cross_site if SecurityPolicy.CROSS_SITE in policies else None
        self.running = running if SecurityPolicy.MAX_REQUESTS_PER_CLIENT in policies else None

    def check(self, request: Request, match: RouteMatch) -> None:
        route = match.route
        if self.hosts is not None and not self.hosts.allows(request.host):
            log.debug("Served unknown host %r (report_only)", request.host)
            _report(request, match, SecurityEventKind.HOST, SecurityEventReason.UNKNOWN_HOST)
        if (
            self.cross_site is not None
            and (route is None or route.cross_site is CrossSite.CHECK)
            and not self.cross_site._allows(request, report_only=True)
        ):
            _report(request, match, SecurityEventKind.CROSS_SITE, SecurityEventReason.FOREIGN_ORIGIN)
        # A request past the limit doesn't count, as if it had been refused: it must not cause further reports.
        if self.running is not None and not self.running.enter(request):
            _report(request, match, SecurityEventKind.THROTTLING, SecurityEventReason.REQUEST_LIMIT)


def _report(request: Request, match: RouteMatch, kind: SecurityEventKind, reason: SecurityEventReason) -> None:
    request.match_info = MatchInfo(match.route, match.params, match.allowed)  # the event names the route
    emit(request, kind, SecurityEventOutcome.REPORTED, reason)
