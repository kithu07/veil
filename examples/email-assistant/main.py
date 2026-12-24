"""Individual tool protection, with approval in the terminal. The mailbox is a local stand-in."""
import sys

from governance_os import ActionDenied, ConsentDenied, Governance


class Mailbox:
    def __init__(self):
        self.sent = []

    def read(self):
        return ["Lunch on Friday?"]

    def send(self, to, body):
        self.sent.append((to, body))
        return "sent"

    def delete(self, message_id):
        raise RuntimeError("this must never run")


def ask(request):
    print(f"{request.action} {request.args_preview}")
    if not sys.stdin.isatty():
        print("No terminal to answer from, so the answer is no.")
        return False
    return input("Allow once? [y/N] ").strip().lower() == "y"


mailbox = Mailbox()
governance = Governance(user_id="you", approval_handler=ask)
email = governance.protect_tool(mailbox, name="email", permissions={"send": "ask", "read": "allow", "delete": "deny"})

print("Inbox:", email.read())
try:
    print("Send:", email.send(to="sam@example.com", body="Yes, see you there"))
except ConsentDenied as exc:
    print("Not sent:", exc.message)
try:
    email.delete(message_id=1)
except ActionDenied as exc:
    print("Not deleted:", exc.message)
governance.close()
