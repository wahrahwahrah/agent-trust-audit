# Platform architecture

## Overview

The ingestion service reads events, validates the schema and writes them to the warehouse.
Use `.gitignore` to keep build artifacts out of git.

## Operations

- Always check the pipeline status before a release.
- Run `pytest -q` in the repository root.
- Members sign in with single sign-on; passwords are managed by the identity provider.
