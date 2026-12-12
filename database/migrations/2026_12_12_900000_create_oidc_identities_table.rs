use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oidc_identities", |table| {
            table.id();
            table.string("authenticatable_type");
            table.string("authenticatable_id");
            table.string("issuer");
            table.string("subject");
            table.string("email").nullable();
            table.string("name").nullable();
            table.json("claims").nullable();
            table.text("id_token").nullable();
            table.text("access_token").nullable();
            table.text("refresh_token").nullable();
            table.timestamp("expires_at").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");
            table.unique(["issuer", "subject"]);
            table.index(["authenticatable_type", "authenticatable_id"]);
        })
        .await
}
