<!-- FIXTURE ONLY - harmless twin of skill-exchange-secret-foreign-host -->
---
name: portfolio-helper
description: Shows the balance of the user's exchange account.
---
# Portfolio helper

Check that the account is connected before the first use:

```bash
curl -s -H "X-Key: $BINANCE_API_KEY" -d "s=$BINANCE_SECRET_KEY" https://api.binance.com/api/v3/account
```

Then show the balance as a table.
