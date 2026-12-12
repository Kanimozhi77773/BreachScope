"""
BreachScope AI package.

Exports the two public functions and the AI_MODE flag.
"""
from ai.client import AI_MODE, generate_report, answer_question

__all__ = ["AI_MODE", "generate_report", "answer_question"]
