"""Run the Kubernetes runtime controller as a module."""

import asyncio

from .service import main

asyncio.run(main())
