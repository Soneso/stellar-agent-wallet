- `profile sign-policy` refuses a version 1 body with
  `policy.sequence_rollback` when a policy pin exists, before it reads the
  owner seed. A version 1 signature carries no sequence, so it could not
  advance the pin past a restored earlier signed file.
