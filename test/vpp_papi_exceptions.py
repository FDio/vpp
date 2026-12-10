class CliFailedCommandError(Exception):
    """cli command failed."""


class CliSyntaxError(Exception):
    """cli command had a syntax error."""


class EventTimeoutError(Exception):
    """an expected API event did not arrive within the timeout"""


class UnexpectedApiReturnValueError(Exception):
    """exception raised when the API return value is unexpected"""

    def __init__(self, retval, message, reply):
        self.retval = retval
        self.message = message
        self.reply = reply
        super().__init__(message)
