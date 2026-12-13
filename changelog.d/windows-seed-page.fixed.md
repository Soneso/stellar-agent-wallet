- On Windows x64, unlocking a wallet allocates its locked seed page directly
  on the heap. Before this change, including in 0.2.0-alpha.1, the page was
  built on the stack first, so a command or MCP tool that unlocked a wallet,
  for example to sign, could end the process with an access violation
  (0xc0000005), depending on how much stack the thread had used before. Linux
  and macOS are not affected.
