"""The local identity harness's shared values: the demo member the seed makes and the scripted phone signs in
as, and the port PersonalID runs on. Django-free, so the scripts import it too."""

DEMO_USERNAME = "identity-demo"
DEMO_PASSWORD = "identity-demo-local-only"
# Demo numbers start +7426 (users.const.TEST_NUMBER_PREFIX).
DEMO_PHONE = "+74260000001"
# The port the harness runs PersonalID on, and the scripted phone talks to.
PORT = 8000
