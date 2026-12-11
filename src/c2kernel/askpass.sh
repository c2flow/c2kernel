#!/bin/sh
# SSH_ASKPASS helper: prints password from child process env without exposing it in argv.
printf '%s\n' "${C2KERNEL_SSH_PASSWORD}"
