"""Input validation. Raise ValidationError with a CLEAR message."""
class ValidationError(ValueError):
    pass

def require_not_empty(value, name="value"):
    if value is None or (hasattr(value, "__len__") and len(value) == 0):
        raise ValidationError(f"{name} must not be empty, got: {value!r}")
    return value

def require_number(value, name="value"):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be a number, got: {value!r}")
    return value

def require_range(value, lo, hi, name="value"):
    require_number(value, name)
    if not (lo <= value <= hi):
        raise ValidationError(f"{name}={value} out of range [{lo}, {hi}]")
    return value

def require_list_of_numbers(value, name="items"):
    require_not_empty(value, name)
    return [require_number(v, f"{name}[{i}]") for i, v in enumerate(value)]
