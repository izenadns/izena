"""Selection and display for the interactive development menu."""


def change_choice(options, value, step):
    return options[(options.index(value) + step) % len(options)]


def choice_label(label, value, configured):
    return f"{label}  {value} (configured)" if configured else f"{label}  < {value} >"
