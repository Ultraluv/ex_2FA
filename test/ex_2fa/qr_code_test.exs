defmodule Ex2FA.QRCodeTest do
  use ExUnit.Case, async: true

  alias Ex2FA.QRCode

  describe "matrix/1" do
    test "generates valid square matrices across Versions 1 through 10" do
      # Payload lengths targeting Versions 1..10 (EC Level L)
      version_lengths = [
        {1, 10, 21},
        {2, 25, 25},
        {3, 45, 29},
        {4, 70, 33},
        {5, 95, 37},
        {6, 120, 41},
        {7, 145, 45},
        {8, 175, 49},
        {9, 210, 53},
        {10, 271, 57}
      ]

      for {_v, len, expected_size} <- version_lengths do
        data = String.duplicate("A", len)
        m = QRCode.matrix(data)

        assert length(m) == expected_size
        assert Enum.all?(m, &(length(&1) == expected_size))
        assert Enum.all?(m, fn row -> Enum.all?(row, &(&1 in [0, 1])) end)

        # Verify all 3 finder patterns (7x7 outer ring + 3x3 center) and dark module
        assert_finder_at(m, 0, 0)
        assert_finder_at(m, 0, expected_size - 7)
        assert_finder_at(m, expected_size - 7, 0)
        assert at(m, expected_size - 8, 8) == 1
      end
    end

    test "handles exact capacity boundary with zero pad codewords (V1 = 17 bytes)" do
      m = QRCode.matrix(String.duplicate("X", 17))
      assert length(m) == 21
    end

    test "raises ArgumentError on empty, non-binary, or oversized data" do
      assert_raise ArgumentError, ~r/must not be empty/, fn ->
        QRCode.matrix("")
      end

      assert_raise ArgumentError, ~r/must be a binary/, fn ->
        QRCode.matrix(12345)
      end

      assert_raise ArgumentError, ~r/maximum supported length/, fn ->
        QRCode.matrix(String.duplicate("A", 272))
      end
    end
  end

  describe "to_terminal/2 and Ex2FA.to_terminal_qr/2" do
    test "renders pure-ASCII QR code for otpauth URI" do
      uri = Ex2FA.otpauth_uri("JBSWY3DPEHPK3PXP", "alice@example.com", issuer: "Ex2FA")
      qr = Ex2FA.to_terminal_qr(uri)
      assert qr == QRCode.to_terminal(uri)

      lines = String.split(qr, "\n")
      # V4 (33x33) + quiet_zone 2 -> 37 rows, each 37 * 2 = 74 ASCII chars wide
      assert length(lines) == 37
      assert Enum.all?(lines, &(byte_size(&1) == 74))
      assert qr =~ "##"
      assert qr =~ "  "

      # Inverted mode, custom characters, and quiet_zone: 0
      custom_qr = QRCode.to_terminal(uri, dark: "@@", light: "..", invert: true, quiet_zone: 0)
      custom_lines = String.split(custom_qr, "\n")
      assert length(custom_lines) == 33
      assert custom_qr =~ "@@"
      assert custom_qr =~ ".."
    end

    test "raises ArgumentError on invalid quiet_zone or dark/light options" do
      assert_raise ArgumentError, ~r/quiet_zone/, fn ->
        QRCode.to_terminal("hello", quiet_zone: -1)
      end

      assert_raise ArgumentError, ~r/dark and light/, fn ->
        QRCode.to_terminal("hello", dark: 123)
      end
    end
  end

  describe "to_svg/2 and Ex2FA.to_svg_qr/2" do
    test "renders valid standalone SVG" do
      uri = Ex2FA.otpauth_uri("JBSWY3DPEHPK3PXP", "alice@example.com", issuer: "Ex2FA")
      svg = Ex2FA.to_svg_qr(uri)
      assert svg == QRCode.to_svg(uri)

      assert String.starts_with?(svg, ~s(<svg xmlns="http://www.w3.org/2000/svg"))
      assert String.ends_with?(svg, "</svg>")
      assert svg =~ ~s(<rect x=")

      custom_svg =
        QRCode.to_svg("hello",
          quiet_zone: 1,
          module_size: 4,
          dark_color: "#111",
          light_color: "#eee"
        )

      assert custom_svg =~ ~s(fill="#111")
      assert custom_svg =~ ~s(fill="#eee")
    end

    test "raises ArgumentError on invalid module_size" do
      assert_raise ArgumentError, ~r/module_size/, fn ->
        QRCode.to_svg("hello", module_size: 0)
      end
    end
  end

  defp at(matrix, r, c), do: matrix |> Enum.at(r) |> Enum.at(c)

  defp assert_finder_at(matrix, top, left) do
    for dr <- 0..6, dc <- 0..6 do
      expected = if dr in [0, 6] or dc in [0, 6] or (dr in 2..4 and dc in 2..4), do: 1, else: 0
      assert at(matrix, top + dr, left + dc) == expected
    end
  end
end
