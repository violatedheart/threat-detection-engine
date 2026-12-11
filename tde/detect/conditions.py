"""Validate a small declarative predicate language."""

from collections.abc import Callable
from urllib.parse import unquote

from tde.schema import Event

Predicate = Callable[[Event], bool]
FIELDS = frozenset(Event.model_fields) | {"intel.kind", "intel.field", "intel.value", "intel.reputation"}


def values(event: Event, field: str) -> tuple:
    if field.startswith("intel."):
        return tuple(getattr(hit, field.partition(".")[2]) for hit in event.intel)
    value = getattr(event, field)
    return tuple(value) if isinstance(value, list) else (value,)


def compile_condition(spec: dict, depth: int = 0) -> Predicate:
    if not isinstance(spec, dict) or not spec or depth > 12:
        raise ValueError("expected a non-empty condition with at most 12 nested levels")
    predicates = []
    for field, operand in spec.items():
        if field in {"all", "any", "not"}:
            if field == "not":
                predicate = compile_condition(operand, depth + 1)
                predicates.append(lambda event, p=predicate: not p(event))
            else:
                if not isinstance(operand, list) or not operand:
                    raise ValueError(f"{field} requires a non-empty list")
                group = tuple(compile_condition(part, depth + 1) for part in operand)
                combine = all if field == "all" else any
                predicates.append(lambda event, g=group, c=combine: c(p(event) for p in g))
        elif field in FIELDS:
            predicates.append(field_condition(field, operand))
        else:
            raise ValueError(f"unknown condition field: {field}")
    return lambda event: all(predicate(event) for predicate in predicates)


def field_condition(field: str, spec: object) -> Predicate:
    if not isinstance(spec, dict):
        spec = {"eq": spec}
    if len(spec) != 1:
        raise ValueError(f"{field}: expected a single operator")
    operator, operand = next(iter(spec.items()))
    match operator:
        case "gte":
            if type(operand) not in (int, float):
                raise ValueError("gte needs a number")
            return lambda event: any(type(value) in (int, float) and value >= operand
                                     for value in values(event, field))
        case "exists":
            if not isinstance(operand, bool):
                raise ValueError("exists needs a boolean")
            return lambda event: any(v is not None and v != "" for v in values(event, field)) == operand
        case "eq":
            if not isinstance(operand, (str, int, float, bool, type(None))):
                raise ValueError("eq needs a scalar")
            return lambda event: any(value == operand for value in values(event, field))
        case "in":
            if not isinstance(operand, list) or not operand or not all(
                isinstance(v, (str, int, float, bool, type(None))) for v in operand
            ):
                raise ValueError("in needs a non-empty list of scalars")
            return lambda event: any(value in operand for value in values(event, field))
        case "contains" | "contains_any":
            options = [operand] if operator == "contains" else operand
            if not isinstance(options, list) or not options or not all(
                isinstance(v, str) and v for v in options
            ):
                raise ValueError("contains needs text; contains_any needs a non-empty list of strings")
            terms = tuple(term.casefold() for term in options)

            def contains(event: Event) -> bool:
                for value in values(event, field):
                    if isinstance(value, str):
                        candidate = unquote(value).casefold() if field == "url" else value.casefold()
                        if any(term in candidate for term in terms):
                            return True
                return False

            return contains
        case _:
            raise ValueError(f"unknown operator: {operator}")
