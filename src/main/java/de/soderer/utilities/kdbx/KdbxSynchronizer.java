package de.soderer.utilities.kdbx;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import de.soderer.utilities.kdbx.data.KdbxCustomDataItem;
import de.soderer.utilities.kdbx.data.KdbxEntry;
import de.soderer.utilities.kdbx.data.KdbxEntryBinary;
import de.soderer.utilities.kdbx.data.KdbxGroup;
import de.soderer.utilities.kdbx.data.KdbxMeta;
import de.soderer.utilities.kdbx.data.KdbxTimes;
import de.soderer.utilities.kdbx.data.KdbxUUID;

/**
 * Merges two KeePass databases on entry level, like the "Synchronize" function of KeePass.
 * <p>
 * The source database is merged into the target database, the target is changed in place:
 * <ul>
 * <li>Groups and entries are matched by their UUID, not by title or path.</li>
 * <li>For an entry contained in both databases, the version with the newer last modification time wins. The other version is kept in the history of the
 * winner, unless the history already contains a version with the same modification time. The histories of both versions are united.</li>
 * <li>Groups contained in both databases get the properties of the newer version. Their content is merged separately.</li>
 * <li>Groups and entries only contained in the source are added to the target.</li>
 * <li>The location (parent group) of a group or entry is taken from the version with the newer location change time.</li>
 * <li>The deleted objects of both databases are united. A group or entry is deleted, if its deletion time is newer than its last modification time.
 * A deleted group is only removed, if it is empty after all deletions, otherwise it is kept with its remaining content.
 * A group or entry modified after its deletion is kept and removed from the deleted objects.</li>
 * <li>Meta data: custom icons and custom data are united, database name, description, default user name, recycle bin and entry templates group are taken from the
 * newer version. Credential settings (e.g. "MasterKeyChanged") of the target are kept.</li>
 * </ul>
 * Attachments are copied with their data, the binary pool of the target is rebuilt by {@link KdbxDatabase#validate()} when writing.
 * Both databases must belong together: if each has exactly one top level group and their UUIDs differ, the merge is refused.
 */
public class KdbxSynchronizer {
	/**
	 * Counts of the changes made by a merge.
	 *
	 * @param addedGroups groups added to the target
	 * @param updatedGroups groups whose properties were taken from the source
	 * @param movedGroups groups moved to another parent group
	 * @param deletedGroups groups removed from the target
	 * @param addedEntries entries added to the target
	 * @param updatedEntries entries whose content was taken from the source
	 * @param movedEntries entries moved to another parent group
	 * @param deletedEntries entries removed from the target
	 */
	public record MergeResult(int addedGroups, int updatedGroups, int movedGroups, int deletedGroups, int addedEntries, int updatedEntries, int movedEntries, int deletedEntries) {
		/**
		 * Returns whether the merge changed anything in the target.
		 *
		 * @return true if anything was changed
		 */
		public boolean hasChanges() {
			return addedGroups + updatedGroups + movedGroups + deletedGroups + addedEntries + updatedEntries + movedEntries + deletedEntries > 0;
		}
	}

	/**
	 * Parent of a group or entry: a group or the top level of the database (group null).
	 *
	 * @param group the parent group or null for the top level of the database
	 */
	private record Parent(KdbxGroup group) {
		KdbxUUID uuid() {
			return group == null ? null : group.getUuid();
		}
	}

	private final KdbxDatabase target;
	private final KdbxDatabase source;

	private final Map<KdbxUUID, Parent> targetGroupParents = new HashMap<>();
	private final Map<KdbxUUID, Parent> targetEntryParents = new HashMap<>();
	private final Map<KdbxUUID, KdbxGroup> targetGroups = new HashMap<>();
	private final Map<KdbxUUID, KdbxEntry> targetEntries = new HashMap<>();

	private int addedGroups = 0;
	private int updatedGroups = 0;
	private int movedGroups = 0;
	private int deletedGroups = 0;
	private int addedEntries = 0;
	private int updatedEntries = 0;
	private int movedEntries = 0;
	private int deletedEntries = 0;

	/**
	 * Creates a synchronizer for one merge.
	 *
	 * @param target database, into which the source is merged; it is changed in place
	 * @param source database, which is merged into the target; it is not changed
	 */
	private KdbxSynchronizer(final KdbxDatabase target, final KdbxDatabase source) {
		this.target = target;
		this.source = source;
	}

	/**
	 * Merges the source database into the target database. The target is changed in place, the source is not changed.
	 *
	 * @param target database, into which the source is merged
	 * @param source database, which is merged into the target
	 * @return counts of the changes made in the target
	 * @throws Exception if the databases do not belong together or an attachment cannot be copied
	 */
	public static MergeResult merge(final KdbxDatabase target, final KdbxDatabase source) throws Exception {
		if (target == null || source == null) {
			throw new IllegalArgumentException("Databases to merge may not be null");
		} else if (target == source) {
			return new MergeResult(0, 0, 0, 0, 0, 0, 0, 0);
		}
		return new KdbxSynchronizer(target, source).merge();
	}

	/**
	 * Executes the merge.
	 *
	 * @return counts of the changes
	 * @throws Exception if the databases do not belong together or an attachment cannot be copied
	 */
	private MergeResult merge() throws Exception {
		checkRelatedDatabases();
		indexTarget();

		final Map<KdbxUUID, ZonedDateTime> deletedObjects = uniteDeletedObjects();

		mergeGroups(source.getGroups(), null);
		mergeEntries(source.getEntries(), null);
		for (final KdbxGroup sourceGroup : source.getAllGroups()) {
			mergeEntries(sourceGroup.getEntries(), sourceGroup.getUuid());
		}

		applyDeletions(deletedObjects);
		target.getDeletedObjects().clear();
		target.getDeletedObjects().putAll(deletedObjects);

		mergeMeta(target.getMeta(), source.getMeta());

		return new MergeResult(addedGroups, updatedGroups, movedGroups, deletedGroups, addedEntries, updatedEntries, movedEntries, deletedEntries);
	}

	/**
	 * Refuses databases, which obviously do not belong together: both have exactly one top level group (the usual root group) with different UUIDs.
	 *
	 * @throws Exception if the root groups differ
	 */
	private void checkRelatedDatabases() throws Exception {
		if (target.getGroups().size() == 1 && source.getGroups().size() == 1
				&& !target.getGroups().get(0).getUuid().equals(source.getGroups().get(0).getUuid())) {
			throw new Exception("Databases do not belong together: different root groups (" + target.getGroups().get(0).getUuid().toHex() + " / " + source.getGroups().get(0).getUuid().toHex() + ")");
		}
	}

	// ---------------------------------------------------------------- index of the target

	/**
	 * Indexes all groups and entries of the target with their parents.
	 */
	private void indexTarget() {
		for (final KdbxGroup group : target.getGroups()) {
			indexGroup(group, new Parent(null));
		}
		for (final KdbxEntry entry : target.getEntries()) {
			targetEntries.put(entry.getUuid(), entry);
			targetEntryParents.put(entry.getUuid(), new Parent(null));
		}
	}

	/**
	 * Indexes a group with its subgroups and entries.
	 *
	 * @param group the group
	 * @param parent its parent
	 */
	private void indexGroup(final KdbxGroup group, final Parent parent) {
		targetGroups.put(group.getUuid(), group);
		targetGroupParents.put(group.getUuid(), parent);
		for (final KdbxEntry entry : group.getEntries()) {
			targetEntries.put(entry.getUuid(), entry);
			targetEntryParents.put(entry.getUuid(), new Parent(group));
		}
		for (final KdbxGroup subGroup : group.getGroups()) {
			indexGroup(subGroup, new Parent(group));
		}
	}

	/**
	 * Resolves the parent in the target for the parent UUID of an object in the source.
	 * If that group does not exist in the target, the object is placed in the single top level group of the target, or on top level if there is none.
	 *
	 * @param sourceParentUuid UUID of the parent group in the source, null for the top level
	 * @return the parent in the target
	 */
	private Parent resolveTargetParent(final KdbxUUID sourceParentUuid) {
		if (sourceParentUuid != null) {
			final KdbxGroup group = targetGroups.get(sourceParentUuid);
			if (group != null) {
				return new Parent(group);
			}
		}
		if (sourceParentUuid != null && target.getGroups().size() == 1) {
			return new Parent(target.getGroups().get(0));
		} else {
			return new Parent(null);
		}
	}

	private List<KdbxGroup> getGroupList(final Parent parent) {
		return parent.group() == null ? target.getGroups() : parent.group().getGroups();
	}

	private List<KdbxEntry> getEntryList(final Parent parent) {
		return parent.group() == null ? target.getEntries() : parent.group().getEntries();
	}

	// ---------------------------------------------------------------- groups

	/**
	 * Merges source groups and recursively their subgroups (parents before children, so new parents exist when their children are added).
	 *
	 * @param sourceGroups the groups of one parent in the source
	 * @param sourceParentUuid UUID of their parent in the source, null for the top level
	 */
	private void mergeGroups(final List<KdbxGroup> sourceGroups, final KdbxUUID sourceParentUuid) {
		for (final KdbxGroup sourceGroup : sourceGroups) {
			final KdbxGroup targetGroup = targetGroups.get(sourceGroup.getUuid());
			if (targetGroup == null) {
				final KdbxGroup newGroup = copyGroupProperties(sourceGroup, new KdbxGroup());
				newGroup.setUuid(sourceGroup.getUuid());
				final Parent parent = resolveTargetParent(sourceParentUuid);
				getGroupList(parent).add(newGroup);
				targetGroups.put(newGroup.getUuid(), newGroup);
				targetGroupParents.put(newGroup.getUuid(), parent);
				addedGroups++;
			} else {
				final ZonedDateTime targetLocationChanged = targetGroup.getTimes().getLocationChanged();
				final ZonedDateTime sourceLocationChanged = sourceGroup.getTimes().getLocationChanged();
				if (isAfter(sourceGroup.getTimes().getLastModificationTime(), targetGroup.getTimes().getLastModificationTime())) {
					copyGroupProperties(sourceGroup, targetGroup);
					updatedGroups++;
				}
				// The location is decided separately by the newer location change time
				if (sourceLocationChanged != null && isAfter(sourceLocationChanged, targetLocationChanged)) {
					moveGroup(targetGroup, sourceParentUuid);
					targetGroup.getTimes().setLocationChanged(sourceLocationChanged);
				} else {
					targetGroup.getTimes().setLocationChanged(targetLocationChanged);
				}
			}
			mergeGroups(sourceGroup.getGroups(), sourceGroup.getUuid());
		}
	}

	/**
	 * Moves a target group to the target group with the given UUID, if that is another parent. A move into its own subtree is skipped.
	 *
	 * @param targetGroup the group to move
	 * @param sourceParentUuid UUID of the new parent, null for the top level
	 */
	private void moveGroup(final KdbxGroup targetGroup, final KdbxUUID sourceParentUuid) {
		final Parent currentParent = targetGroupParents.get(targetGroup.getUuid());
		final Parent newParent = resolveTargetParent(sourceParentUuid);
		if (Objects.equals(currentParent.uuid(), newParent.uuid())) {
			return;
		} else if (newParent.group() != null && (newParent.group() == targetGroup || targetGroup.getGroupByUUID(newParent.uuid()) != null)) {
			// Would create a cycle
			return;
		}
		getGroupList(currentParent).remove(targetGroup);
		getGroupList(newParent).add(targetGroup);
		targetGroupParents.put(targetGroup.getUuid(), newParent);
		movedGroups++;
	}

	/**
	 * Copies the properties of a group (without UUID, subgroups and entries).
	 *
	 * @param from group to copy from
	 * @param to group to copy to
	 * @return the group copied to
	 */
	private static KdbxGroup copyGroupProperties(final KdbxGroup from, final KdbxGroup to) {
		to.setName(from.getName());
		to.setTimes(copyTimes(from.getTimes()));
		to.setNotes(from.getNotes());
		to.setIconID(from.getIconID());
		to.setCustomIconUuid(from.getCustomIconUuid());
		to.setExpanded(from.isExpanded());
		to.setDefaultAutoTypeSequence(from.getDefaultAutoTypeSequence());
		to.setEnableAutoTypeSetting(from.getEnableAutoTypeSetting());
		to.setEnableSearchingSetting(from.getEnableSearchingSetting());
		to.setLastTopVisibleEntry(from.getLastTopVisibleEntry());
		to.setCustomData(copyCustomData(from.getCustomData()));
		return to;
	}

	// ---------------------------------------------------------------- entries

	/**
	 * Merges the entries of one parent of the source.
	 *
	 * @param sourceEntries the entries
	 * @param sourceParentUuid UUID of their parent in the source, null for the top level
	 * @throws Exception if an attachment cannot be copied
	 */
	private void mergeEntries(final List<KdbxEntry> sourceEntries, final KdbxUUID sourceParentUuid) throws Exception {
		for (final KdbxEntry sourceEntry : sourceEntries) {
			final KdbxEntry targetEntry = targetEntries.get(sourceEntry.getUuid());
			if (targetEntry == null) {
				final KdbxEntry newEntry = copyEntry(sourceEntry, true);
				final Parent parent = resolveTargetParent(sourceParentUuid);
				getEntryList(parent).add(newEntry);
				targetEntries.put(newEntry.getUuid(), newEntry);
				targetEntryParents.put(newEntry.getUuid(), parent);
				addedEntries++;
			} else {
				final ZonedDateTime targetLocationChanged = targetEntry.getTimes().getLocationChanged();
				final ZonedDateTime sourceLocationChanged = sourceEntry.getTimes().getLocationChanged();
				if (mergeEntryContent(targetEntry, sourceEntry)) {
					updatedEntries++;
				}
				// The location is decided separately by the newer location change time
				if (sourceLocationChanged != null && isAfter(sourceLocationChanged, targetLocationChanged)) {
					moveEntry(targetEntry, sourceParentUuid);
					targetEntry.getTimes().setLocationChanged(sourceLocationChanged);
				} else {
					targetEntry.getTimes().setLocationChanged(targetLocationChanged);
				}
			}
		}
	}

	/**
	 * Merges the content of an entry contained in both databases.
	 *
	 * @param targetEntry the entry in the target, changed in place
	 * @param sourceEntry the entry in the source
	 * @return true if the content of the source was taken
	 * @throws Exception if an attachment cannot be copied
	 */
	private static boolean mergeEntryContent(final KdbxEntry targetEntry, final KdbxEntry sourceEntry) throws Exception {
		final ZonedDateTime targetModified = targetEntry.getTimes().getLastModificationTime();
		final ZonedDateTime sourceModified = sourceEntry.getTimes().getLastModificationTime();

		final List<KdbxEntry> history = new ArrayList<>();
		for (final KdbxEntry historyEntry : targetEntry.getHistory()) {
			addToHistoryIfMissing(history, historyEntry);
		}
		for (final KdbxEntry historyEntry : sourceEntry.getHistory()) {
			addToHistoryIfMissing(history, copyEntry(historyEntry, false));
		}

		final boolean sourceWins = isAfter(sourceModified, targetModified);
		if (sourceWins) {
			// Keep the current target state as former version
			addToHistoryIfMissing(history, copyEntry(targetEntry, false));
			copyEntryContent(sourceEntry, targetEntry);
		} else if (isAfter(targetModified, sourceModified)) {
			addToHistoryIfMissing(history, copyEntry(sourceEntry, false));
		} else if (!sameContent(targetEntry, sourceEntry)) {
			// Same modification time but different content: keep the source state as former version, so nothing is lost
			addToHistoryIfMissing(history, copyEntry(sourceEntry, false));
		}

		// The current state itself is no history entry
		history.removeIf(historyEntry -> isSameTime(historyEntry.getTimes().getLastModificationTime(), targetEntry.getTimes().getLastModificationTime()) && sameContent(historyEntry, targetEntry));
		history.sort(Comparator.comparing(historyEntry -> toInstantOrMin(historyEntry.getTimes().getLastModificationTime())));
		targetEntry.getHistory().clear();
		targetEntry.getHistory().addAll(history);
		return sourceWins;
	}

	/**
	 * Adds a former version to a history list, unless a version with the same modification time and content is already contained.
	 *
	 * @param history the history list
	 * @param historyEntry the former version
	 */
	private static void addToHistoryIfMissing(final List<KdbxEntry> history, final KdbxEntry historyEntry) {
		for (final KdbxEntry existingEntry : history) {
			if (isSameTime(existingEntry.getTimes().getLastModificationTime(), historyEntry.getTimes().getLastModificationTime()) && sameContent(existingEntry, historyEntry)) {
				return;
			}
		}
		history.add(historyEntry);
	}

	/**
	 * Compares the content of two entries without their history and access statistics.
	 *
	 * @param entry1 first entry
	 * @param entry2 second entry
	 * @return true for the same content
	 */
	private static boolean sameContent(final KdbxEntry entry1, final KdbxEntry entry2) {
		return Objects.equals(entry1.getItems(), entry2.getItems())
				&& Objects.equals(entry1.getTags(), entry2.getTags())
				&& Objects.equals(entry1.getIconID(), entry2.getIconID())
				&& Objects.equals(entry1.getCustomIconUuid(), entry2.getCustomIconUuid())
				&& Objects.equals(entry1.getOverrideURL(), entry2.getOverrideURL())
				&& sameBinaryKeys(entry1, entry2);
	}

	/**
	 * Compares the attachment names of two entries.
	 *
	 * @param entry1 first entry
	 * @param entry2 second entry
	 * @return true for the same attachment names
	 */
	private static boolean sameBinaryKeys(final KdbxEntry entry1, final KdbxEntry entry2) {
		if (entry1.getBinaries().size() != entry2.getBinaries().size()) {
			return false;
		}
		for (int i = 0; i < entry1.getBinaries().size(); i++) {
			if (!Objects.equals(entry1.getBinaries().get(i).getKey(), entry2.getBinaries().get(i).getKey())) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Moves a target entry to the target group with the given UUID, if that is another parent.
	 *
	 * @param targetEntry the entry to move
	 * @param sourceParentUuid UUID of the new parent, null for the top level
	 */
	private void moveEntry(final KdbxEntry targetEntry, final KdbxUUID sourceParentUuid) {
		final Parent currentParent = targetEntryParents.get(targetEntry.getUuid());
		final Parent newParent = resolveTargetParent(sourceParentUuid);
		if (Objects.equals(currentParent.uuid(), newParent.uuid())) {
			return;
		}
		getEntryList(currentParent).remove(targetEntry);
		getEntryList(newParent).add(targetEntry);
		targetEntryParents.put(targetEntry.getUuid(), newParent);
		movedEntries++;
	}

	/**
	 * Creates a deep copy of an entry.
	 *
	 * @param from the entry
	 * @param withHistory true to copy the history entries too
	 * @return the copy with the same UUID
	 * @throws Exception if an attachment cannot be copied
	 */
	private static KdbxEntry copyEntry(final KdbxEntry from, final boolean withHistory) throws Exception {
		final KdbxEntry to = new KdbxEntry();
		to.setUuid(from.getUuid());
		copyEntryContent(from, to);
		if (withHistory) {
			for (final KdbxEntry historyEntry : from.getHistory()) {
				to.getHistory().add(copyEntry(historyEntry, false));
			}
		}
		return to;
	}

	/**
	 * Copies the content of an entry (everything except UUID and history).
	 *
	 * @param from entry to copy from
	 * @param to entry to copy to
	 * @throws Exception if an attachment cannot be copied
	 */
	private static void copyEntryContent(final KdbxEntry from, final KdbxEntry to) throws Exception {
		to.setIconID(from.getIconID());
		to.setCustomIconUuid(from.getCustomIconUuid());
		to.setForegroundColor(from.getForegroundColor());
		to.setBackgroundColor(from.getBackgroundColor());
		to.setOverrideURL(from.getOverrideURL());
		to.setTags(from.getTags());
		to.setTimes(copyTimes(from.getTimes()));
		to.setItems(new LinkedHashMap<>(from.getItems()));
		for (final String protectedKey : new ArrayList<>(to.getProtectedItemKeys())) {
			to.setItemProtected(protectedKey, false);
		}
		for (final String protectedKey : from.getProtectedItemKeys()) {
			to.setItemProtected(protectedKey, true);
		}
		to.setAutoType(from.isAutoTypeEnabled(), from.getAutoTypeDataTransferObfuscation(), from.getAutoTypeDefaultSequence(), from.getAutoTypeAssociationWindow(), from.getAutoTypeAssociationKeystrokeSequence());
		to.setCustomData(copyCustomData(from.getCustomData()));
		to.getBinaries().clear();
		for (final KdbxEntryBinary binary : from.getBinaries()) {
			final KdbxEntryBinary binaryCopy = new KdbxEntryBinary();
			binaryCopy.setKey(binary.getKey());
			// The data is copied, the reference id belongs to the binary pool of the other database
			binaryCopy.setData(binary.getData());
			to.getBinaries().add(binaryCopy);
		}
	}

	// ---------------------------------------------------------------- deletions

	/**
	 * Unites the deleted objects of both databases, keeping the newer deletion time.
	 *
	 * @return the united deleted objects
	 */
	private Map<KdbxUUID, ZonedDateTime> uniteDeletedObjects() {
		final Map<KdbxUUID, ZonedDateTime> deletedObjects = new LinkedHashMap<>(target.getDeletedObjects());
		for (final Map.Entry<KdbxUUID, ZonedDateTime> deletedObject : source.getDeletedObjects().entrySet()) {
			final ZonedDateTime existingTime = deletedObjects.get(deletedObject.getKey());
			if (existingTime == null || isAfter(deletedObject.getValue(), existingTime)) {
				deletedObjects.put(deletedObject.getKey(), deletedObject.getValue());
			}
		}
		return deletedObjects;
	}

	/**
	 * Removes deleted entries and groups from the target. Objects modified after their deletion are kept and removed from the deleted objects.
	 *
	 * @param deletedObjects the united deleted objects, changed in place
	 */
	private void applyDeletions(final Map<KdbxUUID, ZonedDateTime> deletedObjects) {
		for (final KdbxEntry entry : new ArrayList<>(targetEntries.values())) {
			final ZonedDateTime deletionTime = deletedObjects.get(entry.getUuid());
			if (deletionTime != null) {
				if (isAfter(deletionTime, entry.getTimes().getLastModificationTime())) {
					getEntryList(targetEntryParents.get(entry.getUuid())).remove(entry);
					targetEntries.remove(entry.getUuid());
					targetEntryParents.remove(entry.getUuid());
					deletedEntries++;
				} else {
					// Modified after the deletion: keep it
					deletedObjects.remove(entry.getUuid());
				}
			}
		}

		// Bottom up, so subgroups are removed before their parents are checked for being empty
		final List<KdbxGroup> groupsBottomUp = new ArrayList<>(target.getAllGroups());
		groupsBottomUp.sort(Comparator.comparingInt(group -> -getDepth(group)));
		for (final KdbxGroup group : groupsBottomUp) {
			final ZonedDateTime deletionTime = deletedObjects.get(group.getUuid());
			if (deletionTime != null) {
				if (isAfter(deletionTime, group.getTimes().getLastModificationTime()) && group.getGroups().isEmpty() && group.getEntries().isEmpty()) {
					getGroupList(targetGroupParents.get(group.getUuid())).remove(group);
					targetGroups.remove(group.getUuid());
					targetGroupParents.remove(group.getUuid());
					deletedGroups++;
				} else {
					// Modified after the deletion or still containing objects: keep it
					deletedObjects.remove(group.getUuid());
				}
			}
		}
	}

	/**
	 * Depth of a target group, 0 for a top level group.
	 *
	 * @param group the group
	 * @return the depth
	 */
	private int getDepth(final KdbxGroup group) {
		int depth = 0;
		Parent parent = targetGroupParents.get(group.getUuid());
		while (parent != null && parent.group() != null) {
			depth++;
			parent = targetGroupParents.get(parent.uuid());
		}
		return depth;
	}

	// ---------------------------------------------------------------- meta data

	/**
	 * Merges the meta data. Credential and security settings of the target are kept.
	 *
	 * @param targetMeta meta data of the target, changed in place
	 * @param sourceMeta meta data of the source
	 */
	private static void mergeMeta(final KdbxMeta targetMeta, final KdbxMeta sourceMeta) {
		if (isAfter(sourceMeta.getDatabaseNameChanged(), targetMeta.getDatabaseNameChanged())) {
			targetMeta.setDatabaseName(sourceMeta.getDatabaseName());
			targetMeta.setDatabaseNameChanged(sourceMeta.getDatabaseNameChanged());
		}
		if (isAfter(sourceMeta.getDatabaseDescriptionChanged(), targetMeta.getDatabaseDescriptionChanged())) {
			targetMeta.setDatabaseDescription(sourceMeta.getDatabaseDescription());
			targetMeta.setDatabaseDescriptionChanged(sourceMeta.getDatabaseDescriptionChanged());
		}
		if (isAfter(sourceMeta.getDefaultUserNameChanged(), targetMeta.getDefaultUserNameChanged())) {
			targetMeta.setDefaultUserName(sourceMeta.getDefaultUserName());
			targetMeta.setDefaultUserNameChanged(sourceMeta.getDefaultUserNameChanged());
		}
		if (isAfter(sourceMeta.getRecycleBinChanged(), targetMeta.getRecycleBinChanged())) {
			targetMeta.setRecycleBinEnabled(sourceMeta.isRecycleBinEnabled());
			targetMeta.setRecycleBinUUID(sourceMeta.getRecycleBinUUID());
			targetMeta.setRecycleBinChanged(sourceMeta.getRecycleBinChanged());
		}
		if (isAfter(sourceMeta.getEntryTemplatesGroupChanged(), targetMeta.getEntryTemplatesGroupChanged())) {
			targetMeta.setEntryTemplatesGroup(sourceMeta.getEntryTemplatesGroup());
			targetMeta.setEntryTemplatesGroupChanged(sourceMeta.getEntryTemplatesGroupChanged());
		}

		// Custom icons: add missing ones, entries of both databases may use them
		if (sourceMeta.getCustomIcons() != null && !sourceMeta.getCustomIcons().isEmpty()) {
			final Map<KdbxUUID, byte[]> customIcons = targetMeta.getCustomIcons() == null ? new LinkedHashMap<>() : new LinkedHashMap<>(targetMeta.getCustomIcons());
			for (final Map.Entry<KdbxUUID, byte[]> customIcon : sourceMeta.getCustomIcons().entrySet()) {
				customIcons.putIfAbsent(customIcon.getKey(), customIcon.getValue() == null ? null : customIcon.getValue().clone());
			}
			targetMeta.setCustomIcons(customIcons);
		}

		targetMeta.setCustomData(mergeCustomData(targetMeta.getCustomData(), sourceMeta.getCustomData()));
	}

	/**
	 * Unites custom data items by key. For a key contained in both, the item with the newer modification time wins, without times the target item is kept.
	 *
	 * @param targetItems items of the target or null
	 * @param sourceItems items of the source or null
	 * @return the united items or null if both are null
	 */
	private static List<KdbxCustomDataItem> mergeCustomData(final List<KdbxCustomDataItem> targetItems, final List<KdbxCustomDataItem> sourceItems) {
		if (sourceItems == null || sourceItems.isEmpty()) {
			return targetItems;
		}
		final Map<String, KdbxCustomDataItem> itemsByKey = new LinkedHashMap<>();
		if (targetItems != null) {
			for (final KdbxCustomDataItem item : targetItems) {
				itemsByKey.put(item.getKey(), item);
			}
		}
		for (final KdbxCustomDataItem sourceItem : sourceItems) {
			final KdbxCustomDataItem targetItem = itemsByKey.get(sourceItem.getKey());
			if (targetItem == null || isAfter(sourceItem.getLastModificationTime(), targetItem.getLastModificationTime())) {
				itemsByKey.put(sourceItem.getKey(), copyCustomDataItem(sourceItem));
			}
		}
		return new ArrayList<>(itemsByKey.values());
	}

	// ---------------------------------------------------------------- helpers

	private static KdbxTimes copyTimes(final KdbxTimes from) {
		final KdbxTimes to = new KdbxTimes();
		if (from != null) {
			to.setCreationTime(from.getCreationTime());
			to.setLastModificationTime(from.getLastModificationTime());
			to.setLastAccessTime(from.getLastAccessTime());
			to.setExpiryTime(from.getExpiryTime());
			to.setExpires(from.isExpires());
			to.setUsageCount(from.getUsageCount());
			to.setLocationChanged(from.getLocationChanged());
		}
		return to;
	}

	private static List<KdbxCustomDataItem> copyCustomData(final List<KdbxCustomDataItem> from) {
		if (from == null) {
			return null;
		}
		final List<KdbxCustomDataItem> to = new ArrayList<>();
		for (final KdbxCustomDataItem item : from) {
			to.add(copyCustomDataItem(item));
		}
		return to;
	}

	private static KdbxCustomDataItem copyCustomDataItem(final KdbxCustomDataItem from) {
		final KdbxCustomDataItem to = new KdbxCustomDataItem();
		to.setKey(from.getKey());
		to.setValue(from.getValue());
		to.setLastModificationTime(from.getLastModificationTime());
		return to;
	}

	/**
	 * Whether time1 is after time2. An unknown time is older than any known time.
	 */
	private static boolean isAfter(final ZonedDateTime time1, final ZonedDateTime time2) {
		return toInstantOrMin(time1).isAfter(toInstantOrMin(time2));
	}

	private static boolean isSameTime(final ZonedDateTime time1, final ZonedDateTime time2) {
		return toInstantOrMin(time1).equals(toInstantOrMin(time2));
	}

	private static Instant toInstantOrMin(final ZonedDateTime time) {
		return time == null ? Instant.MIN : time.toInstant();
	}
}
