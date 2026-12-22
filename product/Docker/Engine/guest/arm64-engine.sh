#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Replaces the pinned amd64 supervisor's platform gate at fixture assembly.
case "$(uname -m):$(uname -r)" in aarch64:*-chrix-g3*|aarch64:*-chrix-g5*) ;; *) exit 126;; esac
engine_layout='arm64 containers'
