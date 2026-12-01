defmodule Ex2FA.TOTP do
  @moduledoc """
  RFC 6238 Time-based One-Time Password (TOTP) implementation in pure Elixir.

  Supports configurable time intervals, token lengths, hash algorithms
  (`:sha`, `:sha256`, `:sha512`), clock-skew windows, and replay protection
  via `:since` / `:last_used_at` / `:last_step`.
  """

  alias Ex2FA.Crypto
  alias Ex2FA.HOTP

  @default_token_length 6
  @default_interval_length 30
  @default_window 0
  @default_algorithm :sha
  @default_encoding :base32
  @max_step 0xFFFFFFFFFFFFFFFF

  @type time_input ::
          integer()
          | DateTime.t()
          | NaiveDateTime.t()
          | {non_neg_integer(), non_neg_integer(), non_neg_integer()}

  @type option ::
          {:token_length, pos_integer()}
          | {:digits, pos_integer()}
          | {:interval_length, pos_integer()}
          | {:period, pos_integer()}
          | {:window, non_neg_integer()}
          | {:addwindow, integer()}
          | {:algorithm, :sha | :sha1 | :sha256 | :sha512}
          | {:digest_method, :sha | :sha1 | :sha256 | :sha512}
          | {:secret_encoding, :base32 | :raw}
          | {:time, time_input()}
          | {:timestamp, time_input()}
          | {:since, time_input() | nil}
          | {:last_used_at, time_input() | nil}
          | {:last_step, integer() | nil}

  @doc """
  Generates a TOTP token string for the given `secret`.

  ## Options

    * `:token_length` (alias `:digits`) - number of digits (default: `6`)
    * `:interval_length` (alias `:period`) - time step duration in seconds (default: `30`)
    * `:algorithm` (alias `:digest_method`) - `:sha` (`:sha1`), `:sha256`, or `:sha512` (default: `:sha`)
    * `:time` (alias `:timestamp`) - Unix seconds, `DateTime`, or Erlang `{megasecs, secs, microsecs}` tuple (default: current time)
    * `:addwindow` - integer offset of time steps added to the current step (default: `0`)
    * `:secret_encoding` - `:base32` (default) or `:raw`

  """
  @spec generate(binary(), [option()]) :: binary()
  def generate(secret, options \\ []) when is_binary(secret) and is_list(options) do
    interval_length = extract_interval_length(options)
    addwindow = extract_addwindow(options)
    unix_time = extract_unix_time(options)
    step = Integer.floor_div(unix_time, interval_length) + addwindow

    if step < 0 or step > @max_step do
      raise ArgumentError, "computed TOTP time step must be a 64-bit unsigned integer"
    end

    HOTP.generate(secret, step, options)
  end

  @doc """
  Verifies a TOTP `token` against `secret`, returning `{:ok, matched_step}` on
  success or `{:error, :invalid_token}` on failure.

  The returned `matched_step` (or the current timestamp) can be stored and later
  passed as `:last_step` (or `:since` / `:last_used_at`) to prevent token replay
  within the same or earlier time windows.

  ## Replay Protection Options

    * `:since` (alias `:last_used_at`) - timestamp (Unix seconds, `DateTime`, or Erlang timestamp tuple) of the last successful authentication. Any token belonging to a time step `<= div(since, interval_length)` is rejected.
    * `:last_step` - exact last-accepted TOTP step integer. Any token belonging to a time step `<= last_step` is rejected.

  """
  @spec verify(binary(), binary(), [option()]) ::
          {:ok, non_neg_integer()} | {:error, :invalid_token}
  def verify(secret, token, options \\ [])

  def verify(secret, token, options)
      when is_binary(secret) and is_binary(token) and is_list(options) do
    token_length = extract_token_length(options)
    interval_length = extract_interval_length(options)
    window = Keyword.get(options, :window, @default_window)
    addwindow = extract_addwindow(options)
    encoding = Keyword.get(options, :secret_encoding, @default_encoding)

    if is_integer(window) and window >= 0 and byte_size(token) == token_length do
      with {:ok, key} <- Crypto.decode_secret(secret, encoding),
           {:ok, algorithm} <- extract_algorithm(options) do
        unix_time = extract_unix_time(options)
        current_step = Integer.floor_div(unix_time, interval_length) + addwindow
        min_disallowed_step = extract_min_disallowed_step(options, interval_length)

        start_step = max(0, current_step - window)
        end_step = min(current_step + window, @max_step)

        match =
          if start_step <= end_step do
            Enum.reduce(start_step..end_step, nil, fn candidate_step, acc ->
              expected = HOTP.compute_hotp(key, candidate_step, algorithm, token_length)
              allowed? = is_nil(min_disallowed_step) or candidate_step > min_disallowed_step

              if allowed? and Crypto.secure_compare(expected, token) and is_nil(acc) do
                candidate_step
              else
                acc
              end
            end)
          else
            nil
          end

        case match do
          nil -> {:error, :invalid_token}
          matched_step -> {:ok, matched_step}
        end
      else
        _ -> {:error, :invalid_token}
      end
    else
      {:error, :invalid_token}
    end
  end

  def verify(_, _, _), do: {:error, :invalid_token}

  @doc """
  Validates a TOTP `token` against `secret`, returning `{:ok, :pass}` or
  `{:error, :invalid_token}` (or `{:error, "Both secret and token must be strings"}`
  for non-binary inputs, matching `nio_google_authenticator`).
  """
  @spec validate(term(), term(), [option()]) ::
          {:ok, :pass} | {:error, :invalid_token} | {:error, binary()}
  def validate(secret, token, options \\ [])

  def validate(secret, token, options) when is_binary(secret) and is_binary(token) do
    case verify(secret, token, options) do
      {:ok, _matched_step} -> {:ok, :pass}
      {:error, :invalid_token} -> {:error, :invalid_token}
    end
  end

  def validate(_, _, _), do: {:error, "Both secret and token must be strings"}

  @doc """
  Returns the current TOTP time step for the given timestamp and interval length.
  """
  @spec time_step(time_input(), pos_integer()) :: non_neg_integer()
  def time_step(time \\ System.system_time(:second), interval_length \\ @default_interval_length) do
    Integer.floor_div(normalize_time(time), interval_length)
  end

  defp extract_token_length(options) do
    length =
      Keyword.get(options, :token_length, Keyword.get(options, :digits, @default_token_length))

    if is_integer(length) and length > 0 and length <= 10 do
      length
    else
      raise ArgumentError, "token_length must be an integer between 1 and 10"
    end
  end

  defp extract_interval_length(options) do
    interval =
      Keyword.get(
        options,
        :interval_length,
        Keyword.get(options, :period, @default_interval_length)
      )

    if is_integer(interval) and interval > 0 do
      interval
    else
      raise ArgumentError, "interval_length must be a positive integer"
    end
  end

  defp extract_algorithm(options) do
    options
    |> Keyword.get(:digest_method, Keyword.get(options, :algorithm, @default_algorithm))
    |> Crypto.normalize_algorithm()
  end

  defp extract_unix_time(options) do
    case Keyword.fetch(options, :time) do
      {:ok, time} ->
        normalize_time(time)

      :error ->
        case Keyword.fetch(options, :timestamp) do
          {:ok, timestamp} -> normalize_time(timestamp)
          :error -> System.system_time(:second)
        end
    end
  end

  defp extract_addwindow(options) do
    addwindow = Keyword.get(options, :addwindow, 0)

    if is_integer(addwindow) do
      addwindow
    else
      raise ArgumentError, "addwindow must be an integer"
    end
  end

  defp extract_min_disallowed_step(options, interval_length) do
    last_step = Keyword.get(options, :last_step)

    unless is_nil(last_step) or is_integer(last_step) do
      raise ArgumentError, "last_step must be an integer or nil"
    end

    since = Keyword.get(options, :since, Keyword.get(options, :last_used_at))

    since_step =
      case since do
        nil -> nil
        value -> Integer.floor_div(normalize_time(value), interval_length)
      end

    case {last_step, since_step} do
      {nil, nil} -> nil
      {step, nil} -> step
      {nil, step} -> step
      {step1, step2} -> max(step1, step2)
    end
  end

  defp normalize_time(seconds) when is_integer(seconds), do: seconds
  defp normalize_time(%DateTime{} = dt), do: DateTime.to_unix(dt, :second)

  defp normalize_time(%NaiveDateTime{} = ndt) do
    ndt
    |> DateTime.from_naive!("Etc/UTC")
    |> DateTime.to_unix(:second)
  end

  defp normalize_time({megasecs, secs, _microsecs})
       when is_integer(megasecs) and is_integer(secs) do
    megasecs * 1_000_000 + secs
  end

  defp normalize_time(other) do
    raise ArgumentError, "invalid time value: #{inspect(other)}"
  end
end
