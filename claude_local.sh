#!/bin/bash
ANTHROPIC_BASE_URL="http://0.0.0.0:8888" \
ANTHROPIC_AUTH_TOKEN="sk-litellm-dev-key" \
claude --model mistral "$@"
