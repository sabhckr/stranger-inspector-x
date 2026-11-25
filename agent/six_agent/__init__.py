"""Stranger Inspector X endpoint agent.

Runs on a test device whose owner consented. It performs only the documented diagnostic
operations in ``six_agent.ops`` (each can be disabled locally), talks only to the controller it
was paired with (TLS, pinned certificate, Ed25519 device key), and logs every operation it runs
to the terminal and to ``activity.log``. It has no remote shell and runs no arbitrary commands.
"""

__version__ = "0.1.0"
