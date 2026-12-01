# Run with: mix run examples/recovery_codes.exs

IO.puts("=== Ex2FA: Single-Use Recovery Codes ===\n")

# 1. Generate 10 recovery codes and display them once to the user
codes = Ex2FA.generate_recovery_codes(count: 5)
IO.puts("Show these codes to the user once:")
Enum.each(codes, &IO.puts("  - #{&1}"))

# 2. Hash codes with SHA-256 before storing in the database
stored_hashes = Ex2FA.RecoveryCodes.hash_all(codes)
IO.puts("\nStored #{length(stored_hashes)} SHA-256 hashes (sample: #{hd(stored_hashes)})")

# 3. User submits the first code with lowercase and spaces instead of a hyphen
user_input = codes |> hd() |> String.downcase() |> String.replace("-", " ")
IO.puts("\nUser submits: #{inspect(user_input)}")

case Ex2FA.validate_recovery_code(user_input, stored_hashes) do
  {:ok, remaining_hashes} ->
    IO.puts("Valid! Remaining unused codes: #{length(remaining_hashes)}")

    # 4. Reusing the same code fails
    IO.inspect(
      Ex2FA.validate_recovery_code(user_input, remaining_hashes),
      label: "Second attempt with same code"
    )

  {:error, :invalid_code} ->
    IO.puts("Invalid recovery code")
end
