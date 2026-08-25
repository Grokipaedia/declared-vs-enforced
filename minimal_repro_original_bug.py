# minimal_repro_original_bug.py
#
# A small, honest reconstruction of the actual bug pattern found in the
# original UltimateAgentVC tonight — NOT a copy of the real file (that
# file was already patched in this session before this tool existed).
# This reproduces the same two-part shape: a policy list declared at
# init, and a check_policies() method that exists but is never called.

class ToyVC:
    def __init__(self):
        self.policies = ["must_have_tests", "no_secrets"]  # declared, never enforced

    def check_policies(self, changed_files):
        # Real logic — this part isn't the bug. The bug is that nothing
        # in this class ever calls self.check_policies(...).
        violations = []
        if "must_have_tests" in self.policies:
            if not any("test" in f for f in changed_files):
                violations.append("must_have_tests violated")
        return violations

    def commit(self, changed_files):
        # Notice: no self.check_policies(...) call anywhere in here.
        print(f"Committing {changed_files}, no policy check performed.")
