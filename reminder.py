"""UserPromptSubmit hook: puts the short rules in front of Claude with every message.
Your own rules/reminder.local.md is used instead of rules/reminder.md when it exists."""
import os, sys
sys.stdout.reconfigure(encoding='utf-8')
rules = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules')
own = os.path.join(rules, 'reminder.local.md')
print(open(own if os.path.exists(own) else os.path.join(rules, 'reminder.md'), encoding='utf-8-sig').read().strip())
