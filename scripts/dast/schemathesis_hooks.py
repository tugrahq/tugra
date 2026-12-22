"""Hooks of the Schemathesis run (scripts/dast/schemathesis.sh).

Signs every request with a token of the system client `dast`, and asks for a new
one often enough that a run longer than the lifetime of a token keeps working.
The secret is read from the environment of the run.
"""

import os
import random

import requests
import schemathesis


@schemathesis.auth(refresh_interval=120)
class SystemToken:
    def get(self, case, ctx):
        answer = requests.post(
            os.environ["SCAN_TOKEN_URL"],
            auth=("dast", os.environ["DAST_SECRET"]),
            data={"grant_type": "client_credentials", "audience": "tugra"},
            timeout=30,
        )
        answer.raise_for_status()
        return answer.json()["access_token"]

    def set(self, case, data, ctx):
        case.headers = case.headers or {}
        case.headers["Authorization"] = "Bearer " + data


# The path parameters are random, so most requests would end in a 404. Half of
# them name what scripts/dast/up.sh and tugra.yaml made: the user ada, the role
# reader and the client web (the last two belong to the configuration file, so
# a change of them is refused with 409, which is a path worth testing too).
KNOWN = {"user": os.environ.get("ADA_ID"), "role": "reader", "client": "web"}


@schemathesis.hook
def before_call(context, case, **kwargs):
    for name, value in KNOWN.items():
        if value and case.path_parameters and name in case.path_parameters and random.random() < 0.5:
            case.path_parameters[name] = value
