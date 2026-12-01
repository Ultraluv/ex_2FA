defmodule Ex2FA.ChangesetTest do
  use ExUnit.Case, async: true

  defmodule User do
    use Ecto.Schema
    import Ecto.Changeset

    embedded_schema do
      field(:name, :string)
      field(:ga_secret, :string)
      field(:custom_secret, :string)
    end

    def changeset(user, attrs \\ %{}) do
      cast(user, attrs, [:name, :ga_secret, :custom_secret])
    end
  end

  describe "add_secret_to_changeset/1,2,3" do
    test "adds a 16-char Base32 secret to :ga_secret when nil" do
      changeset =
        %User{}
        |> User.changeset(%{name: "Alice"})
        |> Ex2FA.Changeset.add_secret_to_changeset()

      secret = Ecto.Changeset.get_field(changeset, :ga_secret)
      assert is_binary(secret)
      assert byte_size(secret) == 16
      assert {:ok, _} = Base.decode32(secret, padding: false)
    end

    test "does not overwrite an existing secret" do
      existing = "JBSWY3DPEHPK3PXP"

      changeset =
        %User{ga_secret: existing}
        |> User.changeset(%{name: "Alice"})
        |> Ex2FA.Changeset.add_secret_to_changeset()

      assert Ecto.Changeset.get_field(changeset, :ga_secret) == existing
    end

    test "supports custom attribute name and byte_length option" do
      changeset =
        %User{}
        |> User.changeset(%{name: "Alice"})
        |> Ex2FA.Changeset.add_secret_to_changeset(:custom_secret, byte_length: 20)

      secret = Ecto.Changeset.get_field(changeset, :custom_secret)
      assert byte_size(secret) == 32
    end
  end

  describe "regenerate_secret_in_changeset/1,2,3" do
    test "always replaces an existing secret" do
      existing = "JBSWY3DPEHPK3PXP"

      changeset =
        %User{ga_secret: existing}
        |> User.changeset(%{name: "Alice"})
        |> Ex2FA.Changeset.regenerate_secret_in_changeset()

      new_secret = Ecto.Changeset.get_field(changeset, :ga_secret)
      assert is_binary(new_secret)
      assert byte_size(new_secret) == 16
      assert new_secret != existing
    end
  end
end
