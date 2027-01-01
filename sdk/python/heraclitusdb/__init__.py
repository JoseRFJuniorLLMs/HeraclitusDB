# SPDX-License-Identifier: Apache-2.0
# Desenvolvedor: Jose R F Junior
# web2ajax@gmail.com

"""heraclitusdb — cliente Python para o HeraclitusDB.

import heraclitusdb
db = heraclitusdb.connect("127.0.0.1:7474")
"""

from .client import NEW, Client, HeraclitusError, connect, pseudonym

__version__ = "2.0.0"
__all__ = ["NEW", "Client", "HeraclitusError", "__version__", "connect", "pseudonym"]
