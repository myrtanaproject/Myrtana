"""Channel process entry point: python -m channel ... (started by the core, see channel.process)."""

from .process import run_and_exit

if __name__ == "__main__":
    run_and_exit()
