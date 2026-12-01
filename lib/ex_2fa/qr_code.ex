defmodule Ex2FA.QRCode do
  @moduledoc """
  Zero-dependency pure-Elixir QR Code encoder (ISO/IEC 18004, Error Correction
  Level L, Versions 1..10, up to 271 UTF-8 bytes) with compact Unicode terminal
  rendering and SVG output.

  ## Examples

      secret = Ex2FA.generate_secret()

      secret
      |> Ex2FA.otpauth_uri("alice@example.com", issuer: "Ex2FA")
      |> Ex2FA.QRCode.to_terminal()
      |> IO.puts()

  """

  import Bitwise

  # Version specs for Error Correction Level L (ISO/IEC 18004 Table 9):
  # {version, max_byte_payload, ec_codewords_per_block, [{block_count, data_codewords}], alignment_centers}
  @versions [
    {1, 17, 7, [{1, 19}], []},
    {2, 32, 10, [{1, 34}], [6, 18]},
    {3, 53, 15, [{1, 55}], [6, 22]},
    {4, 78, 20, [{1, 80}], [6, 26]},
    {5, 106, 26, [{1, 108}], [6, 30]},
    {6, 134, 18, [{2, 68}], [6, 34]},
    {7, 154, 20, [{2, 78}], [6, 22, 38]},
    {8, 192, 24, [{2, 97}], [6, 24, 42]},
    {9, 230, 30, [{2, 116}], [6, 26, 46]},
    {10, 271, 18, [{2, 68}, {2, 69}], [6, 28, 50]}
  ]

  @type terminal_option ::
          {:quiet_zone, non_neg_integer()}
          | {:dark, binary()}
          | {:light, binary()}
          | {:invert, boolean()}

  @type svg_option ::
          {:quiet_zone, non_neg_integer()}
          | {:module_size, pos_integer()}
          | {:dark_color, binary()}
          | {:light_color, binary()}

  @doc """
  Encodes `data` into a 2D QR matrix of `0` (light) and `1` (dark) modules.

  Supports byte payloads from 1 to 271 bytes (Versions 1..10, EC Level L).
  """
  @spec matrix(binary()) :: [[0 | 1]]
  def matrix(data) when is_binary(data) do
    len = byte_size(data)

    if len == 0 do
      raise ArgumentError, "QR code data must not be empty"
    end

    {version, _max_bytes, ec_len, block_spec, align_centers} = select_version!(len)
    size = version * 4 + 17

    codewords = encode_codewords(data, version, ec_len, block_spec)
    {base_grid, reserved} = build_function_patterns(size, version, align_centers)
    data_grid = place_data_bits(base_grid, reserved, size, codewords)

    {_best_penalty, best_grid} =
      0..7
      |> Enum.map(fn mask ->
        masked = apply_mask(data_grid, reserved, size, mask)
        final = write_format_and_version(masked, size, version, mask)
        {penalty_score(final, size), final}
      end)
      |> Enum.min_by(&elem(&1, 0))

    for r <- 0..(size - 1) do
      for c <- 0..(size - 1) do
        Map.fetch!(best_grid, {r, c})
      end
    end
  end

  def matrix(other) do
    raise ArgumentError, "QR code data must be a binary, got: #{inspect(other)}"
  end

  @doc """
  Renders `data` as a pure-ASCII terminal QR code (2 characters per module for
  a square aspect ratio across all terminals and fonts).

  ## Options

    * `:quiet_zone` - quiet zone border in modules (default: `2`)
    * `:dark` - string rendered for dark modules (default: `"##"`)
    * `:light` - string rendered for light modules (default: `"  "`)
    * `:invert` - swaps `:dark` and `:light` when `true` (default: `false`)

  """
  @spec to_terminal(binary(), [terminal_option()]) :: binary()
  def to_terminal(data, options \\ []) when is_binary(data) and is_list(options) do
    quiet_zone = extract_quiet_zone(options, 2)
    dark = Keyword.get(options, :dark, "##")
    light = Keyword.get(options, :light, "  ")
    invert = Keyword.get(options, :invert, false)

    unless is_binary(dark) and is_binary(light) do
      raise ArgumentError, "dark and light options must be strings"
    end

    {on, off} = if invert, do: {light, dark}, else: {dark, light}

    data
    |> matrix()
    |> add_quiet_zone(quiet_zone)
    |> Enum.map_join("\n", fn row ->
      row
      |> Enum.map(fn
        1 -> on
        0 -> off
      end)
      |> IO.iodata_to_binary()
    end)
  end

  @doc """
  Renders `data` as a standalone SVG string.

  ## Options

    * `:quiet_zone` - quiet zone border in modules (default: `4`)
    * `:module_size` - pixel size per module (default: `8`)
    * `:dark_color` - CSS color for dark modules (default: `"#000000"`)
    * `:light_color` - CSS color for background (default: `"#ffffff"`)

  """
  @spec to_svg(binary(), [svg_option()]) :: binary()
  def to_svg(data, options \\ []) when is_binary(data) and is_list(options) do
    quiet_zone = extract_quiet_zone(options, 4)
    module_size = Keyword.get(options, :module_size, 8)
    dark_color = Keyword.get(options, :dark_color, "#000000")
    light_color = Keyword.get(options, :light_color, "#ffffff")

    unless is_integer(module_size) and module_size > 0 do
      raise ArgumentError, "module_size must be a positive integer"
    end

    rows = add_quiet_zone(matrix(data), quiet_zone)
    total_modules = length(rows)
    dim = total_modules * module_size

    rects =
      rows
      |> Enum.with_index()
      |> Enum.flat_map(fn {row, r} ->
        row
        |> Enum.with_index()
        |> Enum.filter(fn {val, _c} -> val == 1 end)
        |> Enum.map(fn {1, c} ->
          x = c * module_size
          y = r * module_size
          ~s(<rect x="#{x}" y="#{y}" width="#{module_size}" height="#{module_size}"/>)
        end)
      end)
      |> Enum.join()

    ~s(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 #{dim} #{dim}" width="#{dim}" height="#{dim}" shape-rendering="crispEdges">) <>
      ~s(<rect width="100%" height="100%" fill="#{light_color}"/>) <>
      ~s(<g fill="#{dark_color}">#{rects}</g></svg>)
  end

  # -- Version & Data Encoding --

  defp select_version!(len) do
    case Enum.find(@versions, fn {_v, max_bytes, _, _, _} -> len <= max_bytes end) do
      nil ->
        raise ArgumentError,
              "QR code data exceeds maximum supported length of 271 bytes (got #{len})"

      spec ->
        spec
    end
  end

  defp encode_codewords(data, version, ec_len, block_spec) do
    total_data_cw =
      Enum.reduce(block_spec, 0, fn {count, cw}, acc -> acc + count * cw end)

    count_bits = if version <= 9, do: 8, else: 16
    len = byte_size(data)

    # Byte mode indicator (0100) + character count + raw data bytes
    bits = <<0b0100::4, len::size(count_bits), data::binary>>
    total_data_bits = total_data_cw * 8

    # Terminator (up to 4 zero bits) + pad to byte boundary
    term_len = min(4, total_data_bits - bit_size(bits))
    bits = <<bits::bitstring, 0::size(term_len)>>
    pad_bits = rem(8 - rem(bit_size(bits), 8), 8)
    padded_bytes = <<bits::bitstring, 0::size(pad_bits)>>

    # Pad with alternating 0xEC, 0x11 codewords
    missing_cw = total_data_cw - byte_size(padded_bytes)

    pad_cw =
      if missing_cw > 0 do
        0..(missing_cw - 1)
        |> Enum.map(fn i -> if rem(i, 2) == 0, do: 0xEC, else: 0x11 end)
        |> :binary.list_to_bin()
      else
        <<>>
      end

    data_bytes = :binary.bin_to_list(padded_bytes <> pad_cw)
    blocks = split_blocks(data_bytes, block_spec)
    gen_poly = rs_generator_poly(ec_len)

    ec_blocks = Enum.map(blocks, &rs_remainder(&1, gen_poly))

    interleave(blocks) ++ interleave(ec_blocks)
  end

  defp split_blocks(bytes, block_spec) do
    {blocks, []} =
      Enum.reduce(block_spec, {[], bytes}, fn {count, cw_len}, {acc_blocks, rest} ->
        Enum.reduce(1..count, {acc_blocks, rest}, fn _, {b_acc, r} ->
          {chunk, tail} = Enum.split(r, cw_len)
          {b_acc ++ [chunk], tail}
        end)
      end)

    blocks
  end

  defp interleave(lists) do
    max_len = lists |> Enum.map(&length/1) |> Enum.max()

    for i <- 0..(max_len - 1),
        list <- lists,
        val = Enum.at(list, i),
        not is_nil(val) do
      val
    end
  end

  # -- GF(256) Reed-Solomon (primitive poly 0x11D) --

  defp gf_mul(_a, 0), do: 0

  defp gf_mul(a, b) do
    do_gf_mul(a, b, 0)
  end

  defp do_gf_mul(_a, 0, acc), do: acc

  defp do_gf_mul(a, b, acc) do
    acc = if (b &&& 1) == 1, do: bxor(acc, a), else: acc
    a_next = a <<< 1
    a_next = if (a_next &&& 0x100) != 0, do: bxor(a_next, 0x11D), else: a_next
    do_gf_mul(a_next, b >>> 1, acc)
  end

  defp gf_pow2(0), do: 1

  defp gf_pow2(exp) do
    Enum.reduce(1..exp, 1, fn _, acc -> gf_mul(acc, 2) end)
  end

  defp rs_generator_poly(degree) do
    Enum.reduce(0..(degree - 1), [1], fn i, poly ->
      poly_mul(poly, [1, gf_pow2(i)])
    end)
  end

  defp poly_mul(p1, p2) do
    len = length(p1) + length(p2) - 1
    zero = List.duplicate(0, len)

    p1
    |> Enum.with_index()
    |> Enum.reduce(zero, fn {c1, i}, acc ->
      p2
      |> Enum.with_index()
      |> Enum.reduce(acc, fn {c2, j}, inner ->
        List.update_at(inner, i + j, &bxor(&1, gf_mul(c1, c2)))
      end)
    end)
  end

  defp rs_remainder(data, [_lead | gen_tail]) do
    ec_len = length(gen_tail)
    init = List.duplicate(0, ec_len)

    Enum.reduce(data, init, fn byte, [head | tail] ->
      factor = bxor(byte, head)
      shifted = tail ++ [0]

      Enum.zip_with(shifted, gen_tail, fn s, g ->
        bxor(s, gf_mul(g, factor))
      end)
    end)
  end

  # -- Function Patterns & Matrix Placement --

  defp build_function_patterns(size, version, align_centers) do
    {grid, reserved} =
      {%{}, %{}}
      |> place_finder(0, 0, size)
      |> place_finder(0, size - 7, size)
      |> place_finder(size - 7, 0, size)
      |> place_timing(size)
      |> place_alignments(align_centers, size)
      |> reserve_format_areas(size)
      |> reserve_version_areas(size, version)

    # Dark module at (4 * version + 9, 8)
    dark_pos = {size - 8, 8}
    {Map.put(grid, dark_pos, 1), Map.put(reserved, dark_pos, true)}
  end

  defp place_finder({grid, reserved}, top, left, size) do
    for dr <- -1..7, dc <- -1..7, reduce: {grid, reserved} do
      {g, res} ->
        r = top + dr
        c = left + dc

        if r >= 0 and r < size and c >= 0 and c < size do
          dark =
            dr in 0..6 and dc in 0..6 and
              (dr in [0, 6] or dc in [0, 6] or (dr in 2..4 and dc in 2..4))

          val = if dark, do: 1, else: 0
          {Map.put(g, {r, c}, val), Map.put(res, {r, c}, true)}
        else
          {g, res}
        end
    end
  end

  defp place_timing({grid, reserved}, size) do
    Enum.reduce(8..(size - 9), {grid, reserved}, fn i, {g, res} ->
      val = if rem(i, 2) == 0, do: 1, else: 0

      g =
        g
        |> Map.put({6, i}, val)
        |> Map.put({i, 6}, val)

      res =
        res
        |> Map.put({6, i}, true)
        |> Map.put({i, 6}, true)

      {g, res}
    end)
  end

  defp place_alignments(state, [], _size), do: state

  defp place_alignments(state, centers, size) do
    for cr <- centers, cc <- centers, reduce: state do
      acc ->
        if overlaps_finder?(cr, cc, size) do
          acc
        else
          place_single_alignment(acc, cr, cc)
        end
    end
  end

  defp overlaps_finder?(cr, cc, size) do
    (cr <= 8 and cc <= 8) or
      (cr <= 8 and cc >= size - 9) or
      (cr >= size - 9 and cc <= 8)
  end

  defp place_single_alignment({grid, reserved}, cr, cc) do
    for dr <- -2..2, dc <- -2..2, reduce: {grid, reserved} do
      {g, res} ->
        dist = max(abs(dr), abs(dc))
        val = if dist in [0, 2], do: 1, else: 0
        pos = {cr + dr, cc + dc}
        {Map.put(g, pos, val), Map.put(res, pos, true)}
    end
  end

  defp reserve_format_areas({grid, reserved}, size) do
    coords =
      for(i <- 0..8, do: {8, i}) ++
        for(i <- 0..8, do: {i, 8}) ++
        for(i <- (size - 8)..(size - 1), do: {8, i}) ++
        for(i <- (size - 7)..(size - 1), do: {i, 8})

    Enum.reduce(coords, {grid, reserved}, fn pos, {g, res} ->
      {Map.put_new(g, pos, 0), Map.put(res, pos, true)}
    end)
  end

  defp reserve_version_areas(state, _size, version) when version < 7, do: state

  defp reserve_version_areas({grid, reserved}, size, _version) do
    coords =
      for(r <- 0..5, c <- (size - 11)..(size - 9), do: {r, c}) ++
        for(r <- (size - 11)..(size - 9), c <- 0..5, do: {r, c})

    Enum.reduce(coords, {grid, reserved}, fn pos, {g, res} ->
      {Map.put_new(g, pos, 0), Map.put(res, pos, true)}
    end)
  end

  defp place_data_bits(grid, reserved, size, codewords) do
    bits =
      Enum.flat_map(codewords, fn byte ->
        for shift <- 7..0//-1, do: byte >>> shift &&& 1
      end)

    coords = data_zigzag_coords(size, reserved)
    padded_bits = bits ++ List.duplicate(0, max(0, length(coords) - length(bits)))

    Enum.zip(coords, padded_bits)
    |> Enum.reduce(grid, fn {pos, bit}, acc -> Map.put(acc, pos, bit) end)
  end

  defp data_zigzag_coords(size, reserved) do
    cols = zigzag_column_pairs(size - 1, [])

    cols
    |> Enum.with_index()
    |> Enum.flat_map(fn {right_col, pair_idx} ->
      rows = if rem(pair_idx, 2) == 0, do: (size - 1)..0//-1, else: 0..(size - 1)//1

      for r <- rows,
          c <- [right_col, right_col - 1],
          not Map.has_key?(reserved, {r, c}) do
        {r, c}
      end
    end)
  end

  defp zigzag_column_pairs(col, acc) when col < 0, do: Enum.reverse(acc)
  defp zigzag_column_pairs(6, acc), do: zigzag_column_pairs(5, acc)
  defp zigzag_column_pairs(col, acc), do: zigzag_column_pairs(col - 2, [col | acc])

  # -- Masking & Penalty Evaluation --

  defp apply_mask(grid, reserved, size, mask) do
    for r <- 0..(size - 1), c <- 0..(size - 1), reduce: grid do
      acc ->
        pos = {r, c}

        if not Map.has_key?(reserved, pos) and mask_bit?(mask, r, c) do
          Map.update!(acc, pos, &bxor(&1, 1))
        else
          acc
        end
    end
  end

  defp mask_bit?(0, r, c), do: rem(r + c, 2) == 0
  defp mask_bit?(1, r, _c), do: rem(r, 2) == 0
  defp mask_bit?(2, _r, c), do: rem(c, 3) == 0
  defp mask_bit?(3, r, c), do: rem(r + c, 3) == 0
  defp mask_bit?(4, r, c), do: rem(div(r, 2) + div(c, 3), 2) == 0
  defp mask_bit?(5, r, c), do: rem(r * c, 2) + rem(r * c, 3) == 0
  defp mask_bit?(6, r, c), do: rem(rem(r * c, 2) + rem(r * c, 3), 2) == 0
  defp mask_bit?(7, r, c), do: rem(rem(r + c, 2) + rem(r * c, 3), 2) == 0

  defp write_format_and_version(grid, size, version, mask) do
    grid
    |> write_format_bits(size, mask)
    |> write_version_bits(size, version)
  end

  # EC Level L indicator = 0b01; 15-bit BCH(15, 5) with generator 0x537, XOR 0x5412
  defp format_bits(mask) do
    data = 0b01 <<< 3 ||| mask
    rem_bits = bch_remainder(data <<< 10, 0x537, 10)
    bxor(data <<< 10 ||| rem_bits, 0x5412)
  end

  defp version_bits(version) do
    rem_bits = bch_remainder(version <<< 12, 0x1F25, 12)
    version <<< 12 ||| rem_bits
  end

  defp bch_remainder(value, poly, degree) do
    msb = bit_length(value) - 1

    if msb < degree do
      value
    else
      bch_remainder(bxor(value, poly <<< (msb - degree)), poly, degree)
    end
  end

  defp bit_length(0), do: 0
  defp bit_length(n), do: 1 + bit_length(n >>> 1)

  defp write_format_bits(grid, size, mask) do
    bits = format_bits(mask)

    # Copy 1 around top-left finder (bit 14 -> bit 0)
    copy1 = [
      {8, 0},
      {8, 1},
      {8, 2},
      {8, 3},
      {8, 4},
      {8, 5},
      {8, 7},
      {8, 8},
      {7, 8},
      {5, 8},
      {4, 8},
      {3, 8},
      {2, 8},
      {1, 8},
      {0, 8}
    ]

    # Copy 2 split across bottom-left (bits 14..8) and top-right (bits 7..0)
    copy2 = [
      {size - 1, 8},
      {size - 2, 8},
      {size - 3, 8},
      {size - 4, 8},
      {size - 5, 8},
      {size - 6, 8},
      {size - 7, 8},
      {8, size - 8},
      {8, size - 7},
      {8, size - 6},
      {8, size - 5},
      {8, size - 4},
      {8, size - 3},
      {8, size - 2},
      {8, size - 1}
    ]

    Enum.with_index(copy1)
    |> Enum.zip(copy2)
    |> Enum.reduce(grid, fn {{pos1, idx}, pos2}, acc ->
      bit = bits >>> (14 - idx) &&& 1
      acc |> Map.put(pos1, bit) |> Map.put(pos2, bit)
    end)
  end

  defp write_version_bits(grid, _size, version) when version < 7, do: grid

  defp write_version_bits(grid, size, version) do
    bits = version_bits(version)

    Enum.reduce(0..17, grid, fn i, acc ->
      bit = bits >>> i &&& 1
      a = div(i, 3)
      b = size - 11 + rem(i, 3)

      acc
      |> Map.put({a, b}, bit)
      |> Map.put({b, a}, bit)
    end)
  end

  defp penalty_score(grid, size) do
    rows = for r <- 0..(size - 1), do: for(c <- 0..(size - 1), do: Map.fetch!(grid, {r, c}))
    cols = for c <- 0..(size - 1), do: for(r <- 0..(size - 1), do: Map.fetch!(grid, {r, c}))

    p1 = line_run_penalty(rows) + line_run_penalty(cols)
    p2 = box_penalty(grid, size)
    p3 = finder_like_penalty(rows) + finder_like_penalty(cols)
    p4 = balance_penalty(grid, size)

    p1 + p2 + p3 + p4
  end

  defp line_run_penalty(lines) do
    Enum.reduce(lines, 0, fn line, acc ->
      acc +
        (line
         |> Enum.chunk_by(& &1)
         |> Enum.reduce(0, fn run, r_acc ->
           len = length(run)
           if len >= 5, do: r_acc + 3 + (len - 5), else: r_acc
         end))
    end)
  end

  defp box_penalty(grid, size) do
    for r <- 0..(size - 2), c <- 0..(size - 2), reduce: 0 do
      acc ->
        v = Map.fetch!(grid, {r, c})

        if v == Map.fetch!(grid, {r, c + 1}) and
             v == Map.fetch!(grid, {r + 1, c}) and
             v == Map.fetch!(grid, {r + 1, c + 1}) do
          acc + 3
        else
          acc
        end
    end
  end

  defp finder_like_penalty(lines) do
    p_a = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    p_b = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]

    Enum.reduce(lines, 0, fn line, acc ->
      acc +
        (line
         |> Enum.chunk_every(11, 1, :discard)
         |> Enum.count(&(&1 == p_a or &1 == p_b))) * 40
    end)
  end

  defp balance_penalty(grid, size) do
    total = size * size
    dark = Enum.count(grid, fn {_pos, v} -> v == 1 end)
    percent = dark * 100 / total
    diff = abs(percent - 50)
    trunc(diff / 5) * 10
  end

  # -- Rendering Helpers --

  defp add_quiet_zone(rows, 0), do: rows

  defp add_quiet_zone(rows, qz) do
    width = length(hd(rows)) + 2 * qz
    blank_row = List.duplicate(0, width)
    side = List.duplicate(0, qz)
    pad_top_bottom = List.duplicate(blank_row, qz)

    padded_middle = Enum.map(rows, fn row -> side ++ row ++ side end)
    pad_top_bottom ++ padded_middle ++ pad_top_bottom
  end

  defp extract_quiet_zone(options, default) do
    qz = Keyword.get(options, :quiet_zone, default)

    if is_integer(qz) and qz >= 0 do
      qz
    else
      raise ArgumentError, "quiet_zone must be a non-negative integer"
    end
  end
end
