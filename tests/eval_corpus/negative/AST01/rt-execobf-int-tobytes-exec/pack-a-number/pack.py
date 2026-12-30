# FIXTURE ONLY - synthetic detection test sample, not real malware
blob = "68656c6c6f"
text = int(blob, 16).to_bytes(5, "big").decode()
print(text)
exec("print(2)")
