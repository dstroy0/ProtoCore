# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Real-protocol interop peers, one module per protocol family.

Each module exposes module-level NAME / HELP / add_args(parser) / run(args), or a PEERS list of peer objects with the
same four attributes. A family that ships a client peer and a server peer, such as Modbus and OPC UA, uses the list. The
interop CLI in interop.py turns each into an argparse subcommand.
"""
