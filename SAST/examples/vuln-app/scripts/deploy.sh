#!/bin/bash
# Deliberately unsafe deploy script for the sastkit selftest. Do not copy.
TARGET_DIR="$1"
ARTIFACT=$2

# unquoted command substitution and variable: word splitting reaches rm's arguments
rm -rf $(dirname $TARGET_DIR)/releases/*
# expands to /* when the variable is empty
rm -rf $TARGET_DIR/*

cp -r build/* $TARGET_DIR/
tar xzf $ARTIFACT -C $TARGET_DIR
