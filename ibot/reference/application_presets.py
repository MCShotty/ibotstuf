"""Select the application callback and apply its assignments to the current options."""

from ntpath import basename


_ASCII_LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')


def process_preset(process_path, applications, assignments, initial):
    """Use the main process filename and the recorded table from one Intel build."""
    key = basename(process_path)
    if key[-4:].translate(_ASCII_LOWER) == '.exe':
        key = key[:-4]
    folded = key.translate(_ASCII_LOWER)
    record = next((row for row in applications if row['name'].translate(_ASCII_LOWER) == folded), None)
    callback = (record['callback_rva'] or None) if record else None
    options = dict(initial)
    if callback:
        options.update(assignments[callback])
    return dict(normalized_key=key, recognized=record is not None, callback_rva=callback, settings=options)
