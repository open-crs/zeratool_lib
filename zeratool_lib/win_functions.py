import json
import logging

import r2pipe

log = logging.getLogger(__name__)


def translate_win_names_to_refs(binary_name, win_function_names):
    win_functions_refs = {}

    radare = r2pipe.open(binary_name)
    radare.cmd("aaa")

    symbols = json.loads(radare.cmd("isj"))
    for symbol in symbols:
        if symbol.get("type") == "FUNC" and symbol.get("name") in win_function_names:
            win_functions_refs[symbol["name"]] = {"fcn_addr": symbol["vaddr"]}

    return win_functions_refs
