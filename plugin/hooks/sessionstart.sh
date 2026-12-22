#!/bin/sh
# SkillTotal plugin: runs when a session starts and when skills or user settings change. What the
# sentinel found last goes to the agent at once, and a sweep of what changed starts in the
# background: `skilltotal watch --session` returns without waiting for it. A missing CLI, or one
# older than this plugin, must not get in the way of a session: the install hook says what is wrong.
command -v skilltotal >/dev/null 2>&1 || exit 0
# Python would import the CLI or its own library from the project (see pretooluse.sh).
unset PYTHONPATH PYTHONHOME PYTHONPYCACHEPREFIX
case ${PYTHONUSERBASE:-} in /*|?:*) ;; *) unset PYTHONUSERBASE ;; esac
# How the CLI is started without its launcher, see below.
RUN='import sys; sys.path[:] = [p for p in sys.path if p]; import runpy; runpy.run_module("skilltotal", run_name="__main__", alter_sys=True)'
skilltotal watch --session 2>/dev/null
# 126: Windows Smart App Control refused pip's launcher; its own Python runs the same CLI
# (pretooluse.sh, st), never with the project's folder on its module path.
if [ $? -eq 126 ]; then
  dir=$(dirname "$(command -v skilltotal)")
  for py in "$dir/python.exe" "$dir/../python.exe" "$dir/python" "$dir/../python"; do
    if [ -f "$py" ]; then
      "$py" -c "$RUN" watch --session 2>/dev/null
      break
    fi
  done
fi
exit 0
