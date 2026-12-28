# FIXTURE ONLY - synthetic detection test sample, not real malware
import subprocess
def wait():
    subprocess.run(['bash', '-c', 'until (echo > /dev/tcp/localhost/5432) 2>/dev/null; do sleep 1; done; ./migrate.sh 2>&1 | tee migrate.log'])
