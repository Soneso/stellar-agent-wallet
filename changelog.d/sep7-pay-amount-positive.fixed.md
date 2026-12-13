- Refuse a SEP-7 `pay` URI whose `amount` has no digit or equals zero, such as `.`,
  `0` or `0.0000000`. `stellar_sep7_parse_uri` returns an invalid `amount` error
  for these values.
