//! The database's own CustomData (`Meta/CustomData`): key and value pairs
//! KeePassXC and KeePass 2 keep without knowing them.

use zeroize::Zeroizing;

use super::database::Database;
use super::error::{KdbxError, Result};
use super::layout::{child_or_append, element, text};
use super::xml::{Element, Node};

/// Items under this prefix are settings of one copy of the database. A merge
/// never takes them over: one turned off here would come back with the next
/// sync, and a shared database could bring its own.
pub(crate) const LOCAL_PREFIX: &str = "SailVault/Local/";

/// A reader may take any of several keys, so every one counts.
fn keys(item: &Element) -> impl Iterator<Item = Zeroizing<String>> + '_ {
    item.children_named("Key").map(Element::text)
}

pub(super) fn is_local(item: &Element) -> bool {
    keys(item).any(|key| key.starts_with(LOCAL_PREFIX))
}

fn has_key(node: &Node, key: &str) -> bool {
    matches!(node, Node::Element(item) if keys(item).any(|k| *k == *key))
}

impl Database {
    pub(crate) fn custom_data(&self, key: &str) -> Option<Zeroizing<String>> {
        self.meta()?
            .children_named("CustomData")
            .flat_map(Element::elements)
            .find(|item| keys(item).any(|k| *k == *key))?
            .child("Value")
            .map(Element::text)
    }

    pub(crate) fn set_custom_data(&mut self, key: &str, value: &str) -> Result<()> {
        self.remove_custom_data(key);
        let meta = self
            .document_mut()
            .child_mut("Meta")
            .ok_or(KdbxError::InvalidXml("missing Meta"))?;
        let item = element("Item", vec![text("Key", key), text("Value", value)]);
        child_or_append(meta, "CustomData")
            .children
            .push(Node::Element(item));
        Ok(())
    }

    /// Drops the item, and a CustomData element that is empty without it;
    /// false when there was none.
    pub(crate) fn remove_custom_data(&mut self, key: &str) -> bool {
        let Some(meta) = self.document_mut().child_mut("Meta") else {
            return false;
        };
        let mut removed = false;
        meta.children.retain_mut(|child| {
            let Node::Element(data) = child else {
                return true;
            };
            if data.name != "CustomData" || !data.children.iter().any(|item| has_key(item, key)) {
                return true;
            }
            removed = true;
            data.children.retain(|item| !has_key(item, key));
            data.elements().next().is_some()
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{CompositeKey, KdfLevel};

    fn database() -> Database {
        let key = CompositeKey::new(Some(b"test"), None).unwrap();
        Database::create(key, "Test", KdfLevel::Standard, 0).unwrap()
    }

    fn item(keys: &[&str], value: &str) -> Element {
        let mut children: Vec<Element> = keys.iter().map(|key| text("Key", key)).collect();
        children.push(text("Value", value));
        element("Item", children)
    }

    fn add_list(database: &mut Database, items: Vec<Element>) {
        let meta = database.document_mut().child_mut("Meta").unwrap();
        meta.children
            .push(Node::Element(element("CustomData", items)));
    }

    #[test]
    fn removing_an_item_keeps_every_other_one_in_every_list() {
        let mut database = database();
        add_list(&mut database, vec![item(&["mine"], "1")]);
        add_list(
            &mut database,
            vec![item(&["other"], "2"), item(&["mine"], "3")],
        );
        add_list(&mut database, Vec::new());
        assert_eq!(*database.custom_data("mine").unwrap(), "1");
        database.remove_custom_data("mine");
        assert!(database.custom_data("mine").is_none());
        assert_eq!(*database.custom_data("other").unwrap(), "2");
        let lists = database.meta().unwrap().children_named("CustomData");
        assert_eq!(lists.count(), 2);
    }

    #[test]
    fn a_merge_skips_an_item_that_hides_a_local_key() {
        let local = format!("{LOCAL_PREFIX}Test");
        let mut source = database();
        add_list(
            &mut source,
            vec![item(&["harmless", &local], "1"), item(&["other"], "2")],
        );
        let mut target = database();
        target.merge_from(&source).unwrap();
        assert!(target.custom_data(&local).is_none());
        assert!(target.custom_data("harmless").is_none());
        assert_eq!(*target.custom_data("other").unwrap(), "2");
    }
}
