if Code.ensure_loaded?(Ecto.Changeset) do
  defmodule Ex2FA.Changeset do
    @moduledoc """
    Ecto.Changeset helper functions for inserting or regenerating a 2FA secret.

    API-compatible with `NioGoogleAuthenticator.Changeset`. This module is
    automatically compiled when `:ecto` is available in your project.
    """

    import Ex2FA, only: [generate_secret: 0, generate_secret: 1]
    import Ecto.Changeset, only: [get_field: 2, put_change: 3]

    @doc """
    Adds a secret to an `Ecto.Changeset` if the target field is currently `nil`.

    Defaults to `:ga_secret` for compatibility with `nio_google_authenticator`.
    You may pass a custom field atom as the second argument, and optional
    `:byte_length` in `options` (default `10`).

    ## Examples

        user
        |> cast(params, [:name, :ga_secret])
        |> Ex2FA.Changeset.add_secret_to_changeset()

        user
        |> cast(params, [:name, :totp_secret])
        |> Ex2FA.Changeset.add_secret_to_changeset(:totp_secret, byte_length: 20)

    """
    @spec add_secret_to_changeset(Ecto.Changeset.t(), atom(), keyword()) :: Ecto.Changeset.t()
    def add_secret_to_changeset(changeset, attribute_name \\ :ga_secret, options \\ []) do
      case get_field(changeset, attribute_name) do
        nil -> put_change(changeset, attribute_name, build_secret(options))
        _ -> changeset
      end
    end

    @doc """
    Regenerates and replaces the secret on an `Ecto.Changeset`, regardless of
    whether a value already exists.

    Defaults to `:ga_secret` for compatibility with `nio_google_authenticator`.
    """
    @spec regenerate_secret_in_changeset(Ecto.Changeset.t(), atom(), keyword()) ::
            Ecto.Changeset.t()
    def regenerate_secret_in_changeset(changeset, attribute_name \\ :ga_secret, options \\ []) do
      put_change(changeset, attribute_name, build_secret(options))
    end

    defp build_secret(options) do
      case Keyword.get(options, :byte_length) do
        nil -> generate_secret()
        byte_length -> generate_secret(byte_length)
      end
    end
  end
end
