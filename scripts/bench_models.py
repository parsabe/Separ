"""Run the signed catalog's local assistant comparison."""

import sys

from refmon.cli import main

if __name__ == "__main__":
    options = []
    argv = iter(sys.argv[1:])
    for arg in argv:
        if arg in {"--policy", "--public-key"}:
            options.extend((arg, next(argv, "")))
        else:
            options.append(arg)
    model_options = []
    while options and options[0] in {"--policy", "--public-key"}:
        model_options.extend(options[:2])
        del options[:2]
    raise SystemExit(main(["models", *model_options, "bench", *options]))
