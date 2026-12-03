defmodule Ex2FA.MixProject do
  use Mix.Project

  @version "0.1.2"
  @source_url "https://github.com/Ultraluv/ex_2FA"

  def project do
    [
      app: :ex_2fa,
      version: @version,
      elixir: "~> 1.14",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      docs: docs(),
      dialyzer: dialyzer(),
      source_url: @source_url
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto]
    ]
  end

  defp deps do
    [
      {:ecto, "~> 3.0", optional: true},
      {:ex_doc, "~> 0.31", only: :dev, runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp dialyzer do
    [
      plt_file: {:no_warn, "priv/plts/project.plt"}
    ]
  end

  defp description do
    """
    A zero-dependency Elixir Two-Factor Authentication (2FA) library supporting
    TOTP (RFC 6238), HOTP (RFC 4226), dynamic TOTP/HOTP switching, otpauth://
    URIs, terminal & SVG QR codes, recovery codes, and optional Ecto Changeset
    helpers, with full API compatibility for nio_google_authenticator.
    """
  end

  defp package do
    [
      name: "ex_2fa",
      files: ~w(lib .formatter.exs mix.exs README.md LICENSE),
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url}
    ]
  end

  defp docs do
    [
      main: "Ex2FA",
      source_ref: "v#{@version}",
      extras: ["README.md"]
    ]
  end
end
