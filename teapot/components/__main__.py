from teapot import cli_options
from teapot.components.driver import main

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError) as error:
        cli_options.refuse("teapot.components", error)
