- Check the signed certificate pin against the leaf the remote approval
  listener presents. The pin check and the listener read the certificate file
  with one parse, so a file whose pinned certificate the listener skips
  refuses with `approval.cert_pin_mismatch`.
