"""Shared constants of the channel process, the core manager and core_ctl.

Values only: no Windows API calls and no process launching happen here.
"""

# --- Commands of the colony-ctl service pipe -------------------------------------------
# The pipe is held by the core (manager). Clients (variant B):
#   channel process (channel account): only HELLO as the first frame, then answers the core's PING and STOP;
#   core_ctl.py (core account):        STOP or RESET_LIMIT, one request per connection.
CMD_HELLO = "HELLO"              # channel process -> core: "I am running", with the launch token
CMD_PING = "PING"                # core -> channel process; reply PONG
CMD_STOP = "STOP"                # core_ctl -> core and core -> channel process
CMD_RESET_LIMIT = "RESET_LIMIT"  # core_ctl -> core: reset the restart limit
REPLY_PONG = "PONG"

# Commands the core accepts from core_ctl. There are no others.
CTL_OPERATOR_COMMANDS = frozenset({CMD_STOP, CMD_RESET_LIMIT})

# --- Window commands -------------------------------------------------------------------
# Static list of commands the window can issue. The set is the command names of the
# previous window (client/core.py, _dispatch, and client/core_client.py), without
# SHUTDOWN: the window is not allowed to stop anything. The core does not take part in the
# list: the channel process takes it from here. At stage 0 only STATUS is executed; the other
# listed commands get the refusal handler_failed / STAGE0_NOT_IMPLEMENTED, a command not on
# the list gets unknown_command.
WINDOW_CMD_STATUS = "STATUS"  # same value as channel.server.CMD_STATUS
WINDOW_KNOWN_COMMANDS = frozenset({
    WINDOW_CMD_STATUS,
    "START_NODE", "STOP_NODE",
    "SEND", "HISTORY", "DELETE_HISTORY",
    "CONTACTS", "LIST_KEYS", "CHECK_KEY", "ADD_CONTACT", "CONFIRM_NODE",
    "XMPP_CONNECT", "XMPP_DISCONNECT",
})

# --- Refusals to the window ------------------------------------------------------------
ERR_CHANNEL_UNAVAILABLE = "CHANNEL_UNAVAILABLE"  # restart limit: the core refuses
ERR_CORE_UNAVAILABLE = "CORE_UNAVAILABLE"        # the core is silent: no PING for longer than the timeout
ERR_STAGE0_NOT_IMPLEMENTED = "STAGE0_NOT_IMPLEMENTED"  # stage 0 stub: the command is not executed

# --- Channel process exit codes --------------------------------------------------------
EXIT_STOPPED = 0       # stopped by the core's STOP command
EXIT_INTERNAL = 1      # unhandled error
EXIT_CONFIG = 2        # invalid launch parameters (argparse uses the same code)
EXIT_LEAK_LIMIT = 3    # leak limit per core run reached: the core no longer starts the process
EXIT_CORE_LOST = 4     # no service connection to the core (not established or broken)
EXIT_PIPE_FAILED = 5   # could not create the window pipe (name taken, system error)
EXIT_SERVE_ENDED = 6   # the window serving loop ended by itself

# Launch token: the core passes it to the channel process in the environment, which returns it in HELLO.
TOKEN_ENV = "MYRTANA_CHANNEL_TOKEN"
