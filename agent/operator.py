"""The human-handoff channel. When the agent needs a live login / consent /
CAPTCHA, it asks the operator and waits."""
from __future__ import annotations


class Operator:
    def __init__(self, interactive: bool = True):
        self.interactive = interactive

    def ask(self, instruction: str) -> str:
        """Instruct the operator to do something in their browser, then continue."""
        if not self.interactive:
            return "skipped"
        print(f"\n[OPERATOR NEEDED] {instruction}")
        return input("    Press ENTER when done (or type a note): ")

    def confirm(self, question: str) -> bool:
        if not self.interactive:
            return False
        ans = input(f"\n[CONFIRM] {question} [y/N]: ").strip().lower()
        return ans in ("y", "yes")
