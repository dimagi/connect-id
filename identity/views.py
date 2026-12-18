"""The mobile identity endpoints. Each answers 404 while the `identity_services` switch is off, and takes PersonalID's
Basic password only, from an active, unlocked account (`identity.permissions`). See docs/identity/mobile-api.md."""

import logging

from django.utils import timezone
from django.utils.decorators import method_decorator
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.views import APIView
from waffle.decorators import waffle_switch

from flags.const import IDENTITY_SERVICES
from identity import config, submissions
from identity.permissions import UsableAccount
from identity.throttles import IdentityActionsThrottle, IdentityConfigThrottle
from users.auth import DeviceBasicAuthentication

logger = logging.getLogger(__name__)


@method_decorator(waffle_switch(IDENTITY_SERVICES), name="dispatch")
class MobileView(APIView):
    """What the mobile identity endpoints share: the switch, and PersonalID's Basic password from an active, unlocked
    account. No OAuth token is taken, so no authenticator reads a request's body."""

    authentication_classes = [DeviceBasicAuthentication]
    permission_classes = [IsAuthenticated, UsableAccount]


class ApplicationsView(MobileView):
    """GET identity/applications/. Logs how many Applications it returned, and nothing else."""

    throttle_classes = [*api_settings.DEFAULT_THROTTLE_CLASSES, IdentityConfigThrottle]

    def get(self, request):
        applications = config.configs_for(request.user, timezone.now())
        logger.info("identity config: applications=%d", len(applications))
        return Response({"applications": applications})


class ActionsView(MobileView):
    """POST identity/actions/. Nothing before it reads the body: it is read as raw bytes, after its
    declared length is checked, and parsed strictly by the submission itself."""

    throttle_classes = [*api_settings.DEFAULT_THROTTLE_CLASSES, IdentityActionsThrottle]

    def post(self, request):
        submission = submissions.Submission(request.user, timezone.now())
        response = submission.run(request.headers.get("content-length"), lambda: request.body)
        return Response(response.body, status=response.status, headers=response.headers)
