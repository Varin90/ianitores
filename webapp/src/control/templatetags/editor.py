from django import forms, template

register = template.Library()


@register.filter
def original_values(form):
    """Reconstruct the saved baseline after validation or a group draft POST."""
    values = {}
    if not form.is_bound:
        return values
    for bound in form:
        field = bound.field
        if bound.name in ('members', 'instances'):
            values[bound.name] = sorted(str(pk) for pk in field.prepare_value(bound.initial or []))
        elif bound.is_hidden or isinstance(field.widget, forms.PasswordInput):
            continue
        elif isinstance(field.widget, forms.CheckboxInput):
            values[bound.name] = bool(bound.initial)
        else:
            value = field.prepare_value(bound.initial)
            values[bound.name] = '' if value is None else str(value)
    return values
