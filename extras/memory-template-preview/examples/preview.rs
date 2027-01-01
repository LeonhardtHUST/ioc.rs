use memory_template_preview::render;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = [
        (
            "board",
            "<#if open><#list shelves as row><#include \"label\"></#list></#if>",
        ),
        ("label", "[${row.title}]"),
    ];
    let data = r#"{"open":true,"shelves":[{"title":"Folklore"},{"title":"Poetry"}]}"#;
    println!("{}", render("board", &bundle, data)?);
    Ok(())
}
