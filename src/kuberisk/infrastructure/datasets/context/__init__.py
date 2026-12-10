"""Context-analysis scenario catalogue and dataset generator."""

from .catalog import Family, Template, families, pair
from .generator import generate_context

__all__ = ["Family", "Template", "families", "generate_context", "pair"]
