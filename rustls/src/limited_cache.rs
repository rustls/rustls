use alloc::collections::VecDeque;
use core::borrow::Borrow;
use core::hash::Hash;

use crate::hash_map::{Entry, HashMap};

/// A HashMap-alike, which never gets larger than a specified
/// capacity, and evicts the oldest insertion to maintain this.
///
/// The map stores each key's position relative to a moving queue origin.
/// Removing a session leaves a hole rather than scanning and shifting the
/// queue while holding the cache lock.
pub(crate) struct LimitedCache<K, V> {
    map: HashMap<K, (usize, V)>,
    oldest: VecDeque<Option<K>>,
    front: usize,
    max: usize,
}

impl<K: Eq + Hash + Clone, V: Default> LimitedCache<K, V> {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            map: HashMap::with_capacity(max),
            oldest: VecDeque::with_capacity(max),
            front: 0,
            max,
        }
    }

    pub(crate) fn insert(&mut self, k: K, v: V) {
        self.get_or_insert_default_and_edit(k, |value| *value = v);
    }

    pub(crate) fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.map
            .get_mut(k)
            .map(|(_, value)| value)
    }

    pub(crate) fn get<Q: Hash + Eq + ?Sized>(&self, k: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.map.get(k).map(|(_, value)| value)
    }

    pub(crate) fn remove<Q: Hash + Eq + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let (position, value) = self.map.remove(k)?;
        self.oldest[position.wrapping_sub(self.front)] = None;
        Some(value)
    }

    pub(crate) fn get_or_insert_default_and_edit(&mut self, k: K, edit: impl FnOnce(&mut V)) {
        match self.map.entry(k) {
            Entry::Occupied(mut entry) => {
                // Replacing a value does not change its eviction order.
                edit(&mut entry.get_mut().1);
                return;
            }
            Entry::Vacant(entry) => {
                let position = self
                    .front
                    .wrapping_add(self.oldest.len());
                self.oldest
                    .push_back(Some(entry.key().clone()));
                edit(&mut entry.insert((position, V::default())).1);
            }
        }

        if self.map.len() > self.max {
            while let Some(slot) = self.oldest.pop_front() {
                self.front = self.front.wrapping_add(1);
                if let Some(key) = slot {
                    self.map.remove(&key);
                    break;
                }
            }
        }

        // Compact only after a cache's worth of removals. This bounds
        // the queue at twice the cache size even if the oldest key stays.
        if self.oldest.len() - self.map.len() >= self.max {
            self.front = 0;
            let mut position = 0;
            self.oldest.retain(|slot| {
                let Some(key) = slot else {
                    return false;
                };
                // Every occupied queue slot has a matching map entry.
                self.map.get_mut(key).unwrap().0 = position;
                position += 1;
                true
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    type Test = super::LimitedCache<String, usize>;

    #[test]
    fn test_updates_existing_item() {
        let mut t = Test::new(3);
        t.insert("abc".into(), 1);
        t.insert("abc".into(), 2);
        assert_eq!(t.get("abc"), Some(&2));
    }

    #[test]
    fn test_evicts_oldest_item() {
        let mut t = Test::new(3);
        t.insert("abc".into(), 1);
        t.insert("def".into(), 2);
        t.insert("ghi".into(), 3);

        assert_eq!(t.get("abc"), Some(&1));
        assert_eq!(t.get("def"), Some(&2));
        assert_eq!(t.get("ghi"), Some(&3));

        t.insert("jkl".into(), 4);
        assert_eq!(t.get("abc"), None);
        assert_eq!(t.get("jkl"), Some(&4));
    }

    #[test]
    fn test_capacity_one_retains_the_item() {
        let mut t = Test::new(1);
        t.insert("abc".into(), 1);
        assert_eq!(t.get("abc"), Some(&1));
        t.insert("def".into(), 2);
        assert_eq!(t.get("abc"), None);
        assert_eq!(t.get("def"), Some(&2));
    }

    #[test]
    fn test_evicts_second_oldest_item_if_first_removed() {
        let mut t = Test::new(3);
        t.insert("abc".into(), 1);
        t.insert("def".into(), 2);

        assert_eq!(t.remove("abc"), Some(1));

        t.insert("ghi".into(), 3);
        t.insert("jkl".into(), 4);

        assert_eq!(t.get("abc"), None);
        assert_eq!(t.get("def"), Some(&2));
        assert_eq!(t.get("ghi"), Some(&3));
        assert_eq!(t.get("jkl"), Some(&4));
    }

    #[test]
    fn test_evicts_after_second_oldest_item_removed() {
        let mut t = Test::new(3);
        t.insert("abc".into(), 1);
        t.insert("def".into(), 2);

        assert_eq!(t.remove("def"), Some(2));
        assert_eq!(t.get("abc"), Some(&1));

        t.insert("ghi".into(), 3);
        t.insert("jkl".into(), 4);

        assert_eq!(t.get("abc"), Some(&1));
        assert_eq!(t.get("def"), None);
        assert_eq!(t.get("ghi"), Some(&3));
        assert_eq!(t.get("jkl"), Some(&4));

        t.insert("mno".into(), 5);
        assert_eq!(t.get("abc"), None);
        assert_eq!(t.get("mno"), Some(&5));
    }

    #[test]
    fn test_removes_all_items() {
        let mut t = Test::new(3);
        t.insert("abc".into(), 1);
        t.insert("def".into(), 2);

        assert_eq!(t.remove("def"), Some(2));
        assert_eq!(t.remove("abc"), Some(1));

        t.insert("ghi".into(), 3);
        t.insert("jkl".into(), 4);
        t.insert("mno".into(), 5);

        assert_eq!(t.get("abc"), None);
        assert_eq!(t.get("def"), None);
        assert_eq!(t.get("ghi"), Some(&3));
        assert_eq!(t.get("jkl"), Some(&4));
        assert_eq!(t.get("mno"), Some(&5));
    }

    #[test]
    fn reinserted_key_survives_eviction_of_its_old_slot() {
        let mut cache = Test::new(2);
        cache.insert("a".into(), 1);
        cache.insert("b".into(), 2);
        assert_eq!(cache.remove("a"), Some(1));
        cache.insert("a".into(), 3);
        cache.insert("c".into(), 4);
        assert_eq!(cache.remove("b"), None);
        assert_eq!(cache.remove("a"), Some(3));
        assert_eq!(cache.remove("a"), None);
        assert_eq!(cache.remove("c"), Some(4));
    }

    #[test]
    fn repeated_takes_preserve_fifo_order_across_compaction() {
        let mut cache = Test::new(3);
        cache.front = usize::MAX - 1;
        cache.insert("a".into(), 1);
        cache.insert("b".into(), 2);
        for value in 0..100 {
            cache.insert("c".into(), value);
            assert_eq!(cache.remove("c"), Some(value));
        }
        cache.insert("a".into(), 10);
        cache.insert("d".into(), 4);
        cache.insert("e".into(), 5);
        assert_eq!(cache.remove("a"), None);
        assert_eq!(cache.remove("b"), Some(2));
        assert_eq!(cache.remove("d"), Some(4));
        assert_eq!(cache.remove("e"), Some(5));
    }

    #[test]
    fn test_inserts_many_items() {
        let mut t = Test::new(3);

        for _ in 0..10000 {
            t.insert("abc".into(), 1);
            t.insert("def".into(), 2);
            t.insert("ghi".into(), 3);
        }
    }

    #[test]
    fn test_get_or_insert_default_and_edit_evicts_old_items_to_meet_capacity() {
        let mut t = Test::new(3);

        t.get_or_insert_default_and_edit("abc".into(), |v| *v += 1);
        t.get_or_insert_default_and_edit("def".into(), |v| *v += 2);
        t.get_or_insert_default_and_edit("ghi".into(), |v| *v += 3);
        assert_eq!(t.get("abc"), Some(&1));

        // evicts "abc"
        t.get_or_insert_default_and_edit("jkl".into(), |v| *v += 4);
        assert_eq!(t.get("abc"), None);

        // evicts "def"
        t.get_or_insert_default_and_edit("abc".into(), |v| *v += 5);
        assert_eq!(t.get("def"), None);

        // evicts "ghi"
        t.get_or_insert_default_and_edit("def".into(), |v| *v += 6);
        assert_eq!(t.get("ghi"), None);

        assert_eq!(t.get("abc"), Some(&5));
        assert_eq!(t.get("def"), Some(&6));
        assert_eq!(t.get("ghi"), None);
        assert_eq!(t.get("jkl"), Some(&4));
    }

    #[test]
    fn test_get_or_insert_default_and_edit_edits_existing_item() {
        let mut t = Test::new(3);

        t.get_or_insert_default_and_edit("abc".into(), |v| *v += 1);
        t.get_or_insert_default_and_edit("abc".into(), |v| *v += 2);
        t.get_or_insert_default_and_edit("abc".into(), |v| *v += 3);

        assert_eq!(t.get("abc"), Some(&6));
    }
}
