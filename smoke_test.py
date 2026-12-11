from secrets import token_bytes
from NPI_Hybrid_V5_Frozen.hybrid_v5_frozen import hybrid_v5_pred
from pseudonymization import Pseudonymizer, apply_pseudo
text = "Jan 10 12:00:00 demo-host sshd[123]: Invalid user demo_user from 192.0.2.10 port 22"
spans = hybrid_v5_pred(text)
pseudo = Pseudonymizer(token_bytes(32))
result = apply_pseudo(text, spans, pseudo)
assert result == apply_pseudo(text, spans, pseudo)
assert "192.0.2.10" not in result
assert "demo_user" not in result
print(result)
print("SMOKE TEST PASSED")
