package de.soderer.utilities.kdbx;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.ZoneId;
import java.time.ZonedDateTime;

import org.junit.jupiter.api.Test;

import de.soderer.utilities.kdbx.data.KdbxEntry;
import de.soderer.utilities.kdbx.data.KdbxEntryBinary;
import de.soderer.utilities.kdbx.data.KdbxGroup;
import de.soderer.utilities.kdbx.data.KdbxUUID;

/**
 * Tests of {@link KdbxSynchronizer}: a "master" and a "phone" copy of the same database are changed independently and merged.
 */
@SuppressWarnings("static-method")
public class KdbxSynchronizerTest {
	private static final char[] PASSWORD = "Äbc123@".toCharArray();
	private static final ZonedDateTime T0 = ZonedDateTime.of(2026, 1, 1, 10, 0, 0, 0, ZoneId.of("UTC"));

	private static ZonedDateTime time(final int minutes) {
		return T0.plusMinutes(minutes);
	}

	/**
	 * Database with root group "Root", subgroups "Email" and "Bank" and two entries in "Email".
	 */
	private static KdbxDatabase createBaseDatabase() throws Exception {
		final KdbxDatabase database = new KdbxDatabase();
		final KdbxGroup root = new KdbxGroup().withName("Root").withUuid(new KdbxUUID());
		root.getTimes().setLastModificationTime(T0);
		final KdbxGroup email = new KdbxGroup().withName("Email").withUuid(new KdbxUUID());
		email.getTimes().setLastModificationTime(T0);
		final KdbxGroup bank = new KdbxGroup().withName("Bank").withUuid(new KdbxUUID());
		bank.getTimes().setLastModificationTime(T0);
		root.getGroups().add(email);
		root.getGroups().add(bank);
		database.getGroups().add(root);

		final KdbxEntry mail = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("Mail").withUsername("andreas").withPassword("pw-1");
		mail.getTimes().setLastModificationTime(T0);
		final KdbxEntry forum = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("Forum").withUsername("andi").withPassword("forum-1");
		forum.getTimes().setLastModificationTime(T0);
		email.getEntries().add(mail);
		email.getEntries().add(forum);
		return database;
	}

	/**
	 * Copy of a database as written and read again, like two files of the same database.
	 */
	private static KdbxDatabase copyViaFile(final KdbxDatabase database) throws Exception {
		return read(write(database));
	}

	private static byte[] write(final KdbxDatabase database) throws Exception {
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		try (KdbxWriter writer = new KdbxWriter(output)) {
			writer.writeKdbxDatabase(database, PASSWORD);
		}
		return output.toByteArray();
	}

	private static KdbxDatabase read(final byte[] data) throws Exception {
		try (KdbxReader reader = new KdbxReader(new ByteArrayInputStream(data))) {
			return reader.readKdbxDatabase(PASSWORD);
		}
	}

	private static KdbxGroup group(final KdbxDatabase database, final String name) {
		for (final KdbxGroup group : database.getAllGroups()) {
			if (name.equals(group.getName())) {
				return group;
			}
		}
		return null;
	}

	private static KdbxEntry entry(final KdbxDatabase database, final String title) {
		for (final KdbxEntry entry : database.getAllEntries()) {
			if (title.equals(entry.getTitle())) {
				return entry;
			}
		}
		return null;
	}

	@Test
	public void testChangeOnPhoneOnly() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry phoneMail = entry(phone, "Mail");
		phoneMail.setPassword("pw-2");
		phoneMail.getTimes().setLastModificationTime(time(5));

		final KdbxSynchronizer.MergeResult result = KdbxSynchronizer.merge(master, phone);

		assertEquals(1, result.updatedEntries());
		final KdbxEntry merged = entry(master, "Mail");
		assertEquals("pw-2", merged.getPassword());
		assertEquals(1, merged.getHistory().size());
		assertEquals("pw-1", merged.getHistory().get(0).getPassword());
	}

	@Test
	public void testChangeOnBothNewerWins() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		entry(master, "Mail").setPassword("pw-master");
		entry(master, "Mail").getTimes().setLastModificationTime(time(10));
		entry(phone, "Mail").setPassword("pw-phone");
		entry(phone, "Mail").getTimes().setLastModificationTime(time(5));

		KdbxSynchronizer.merge(master, phone);

		final KdbxEntry merged = entry(master, "Mail");
		assertEquals("pw-master", merged.getPassword());
		// Older phone version is kept in the history, nothing is lost
		assertTrue(merged.getHistory().stream().anyMatch(historyEntry -> "pw-phone".equals(historyEntry.getPassword())));
	}

	@Test
	public void testNewEntryAndGroupOnPhone() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry shop = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("Shop").withPassword("shop-1");
		group(phone, "Email").getEntries().add(shop);
		final KdbxGroup games = new KdbxGroup().withName("Games").withUuid(new KdbxUUID());
		final KdbxEntry steam = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("Steam").withPassword("steam-1");
		games.getEntries().add(steam);
		group(phone, "Root").getGroups().add(games);

		final KdbxSynchronizer.MergeResult result = KdbxSynchronizer.merge(master, phone);

		assertEquals(1, result.addedGroups());
		assertEquals(2, result.addedEntries());
		assertTrue(group(master, "Email").getEntries().stream().anyMatch(entry -> "Shop".equals(entry.getTitle())));
		assertEquals("steam-1", group(master, "Games").getEntries().get(0).getPassword());
		assertEquals(group(master, "Root"), master.getGroups().get(0));
		assertEquals(1, master.getGroups().size());
	}

	@Test
	public void testDeletionOnPhone() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry forum = entry(phone, "Forum");
		group(phone, "Email").getEntries().remove(forum);
		phone.getDeletedObjects().put(forum.getUuid(), time(5));

		final KdbxSynchronizer.MergeResult result = KdbxSynchronizer.merge(master, phone);

		assertEquals(1, result.deletedEntries());
		assertNull(entry(master, "Forum"));
		assertTrue(master.getDeletedObjects().containsKey(forum.getUuid()));
	}

	@Test
	public void testDeletionOnPhoneButModifiedLaterOnMaster() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry phoneForum = entry(phone, "Forum");
		group(phone, "Email").getEntries().remove(phoneForum);
		phone.getDeletedObjects().put(phoneForum.getUuid(), time(5));
		entry(master, "Forum").setPassword("forum-2");
		entry(master, "Forum").getTimes().setLastModificationTime(time(10));

		KdbxSynchronizer.merge(master, phone);

		assertEquals("forum-2", entry(master, "Forum").getPassword());
		assertFalse(master.getDeletedObjects().containsKey(phoneForum.getUuid()));
	}

	@Test
	public void testDeletedOnMasterNotRestoredByOldPhoneCopy() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry masterForum = entry(master, "Forum");
		group(master, "Email").getEntries().remove(masterForum);
		master.getDeletedObjects().put(masterForum.getUuid(), time(5));

		KdbxSynchronizer.merge(master, phone);

		assertNull(entry(master, "Forum"));
	}

	@Test
	public void testDeletedGroupOnPhone() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxGroup bank = group(phone, "Bank");
		group(phone, "Root").getGroups().remove(bank);
		phone.getDeletedObjects().put(bank.getUuid(), time(5));

		final KdbxSynchronizer.MergeResult result = KdbxSynchronizer.merge(master, phone);

		assertEquals(1, result.deletedGroups());
		assertNull(group(master, "Bank"));
	}

	@Test
	public void testMovedEntryOnPhone() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry forum = entry(phone, "Forum");
		group(phone, "Email").getEntries().remove(forum);
		group(phone, "Bank").getEntries().add(forum);
		forum.getTimes().setLocationChanged(time(5));

		final KdbxSynchronizer.MergeResult result = KdbxSynchronizer.merge(master, phone);

		assertEquals(1, result.movedEntries());
		assertTrue(group(master, "Bank").getEntries().stream().anyMatch(entry -> "Forum".equals(entry.getTitle())));
		assertFalse(group(master, "Email").getEntries().stream().anyMatch(entry -> "Forum".equals(entry.getTitle())));
	}

	@Test
	public void testAttachmentOfNewEntrySurvivesWriteAndRead() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		final byte[] attachmentData = "secret attachment".getBytes(StandardCharsets.UTF_8);
		final KdbxEntry withAttachment = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("WithAttachment");
		withAttachment.getBinaries().add(new KdbxEntryBinary().withKey("file.txt").withData(attachmentData));
		group(phone, "Bank").getEntries().add(withAttachment);
		// Written and read once more, so the attachment refers to the binary pool of the phone file
		final KdbxDatabase phoneFromFile = copyViaFile(phone);

		KdbxSynchronizer.merge(master, phoneFromFile);
		final KdbxDatabase reread = read(write(master));

		final KdbxEntry entry = entry(reread, "WithAttachment");
		assertNotNull(entry);
		assertArrayEquals(attachmentData, entry.getBinaries().get(0).getData());
	}

	@Test
	public void testMergeTwiceChangesNothing() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		entry(phone, "Mail").setPassword("pw-2");
		entry(phone, "Mail").getTimes().setLastModificationTime(time(5));
		KdbxSynchronizer.merge(master, phone);
		final int historySize = entry(master, "Mail").getHistory().size();

		final KdbxSynchronizer.MergeResult secondResult = KdbxSynchronizer.merge(master, phone);

		assertFalse(secondResult.hasChanges());
		assertEquals(historySize, entry(master, "Mail").getHistory().size());
	}

	@Test
	public void testMergeIsSymmetric() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase phone = copyViaFile(master);
		entry(master, "Mail").setPassword("pw-master");
		entry(master, "Mail").getTimes().setLastModificationTime(time(5));
		entry(phone, "Forum").setPassword("forum-phone");
		entry(phone, "Forum").getTimes().setLastModificationTime(time(6));
		final KdbxDatabase phoneCopy = copyViaFile(phone);
		final KdbxDatabase masterCopy = copyViaFile(master);

		KdbxSynchronizer.merge(master, phone);
		KdbxSynchronizer.merge(phoneCopy, masterCopy);

		assertEquals(entry(master, "Mail").getPassword(), entry(phoneCopy, "Mail").getPassword());
		assertEquals(entry(master, "Forum").getPassword(), entry(phoneCopy, "Forum").getPassword());
	}

	@Test
	public void testUnrelatedDatabasesAreRefused() throws Exception {
		final KdbxDatabase master = createBaseDatabase();
		final KdbxDatabase other = createBaseDatabase();
		assertThrows(Exception.class, () -> KdbxSynchronizer.merge(master, other));
	}

	@Test
	public void testMergeRealFileWithChangedCopy() throws Exception {
		final KdbxDatabase master;
		try (InputStream inputStream = getClass().getClassLoader().getResourceAsStream("kdbx/v4/Database_AES256_AES-KDF.kdbx");
				KdbxReader reader = new KdbxReader(inputStream)) {
			master = reader.readKdbxDatabase(PASSWORD);
		}
		final int entryCount = master.getAllEntries().size();
		final KdbxDatabase phone = copyViaFile(master);
		final KdbxEntry newEntry = new KdbxEntry().withUuid(new KdbxUUID()).withTitle("Added on phone").withPassword("new");
		phone.getGroups().get(0).getEntries().add(newEntry);

		KdbxSynchronizer.merge(master, phone);
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		try (KdbxWriter writer = new KdbxWriter(output)) {
			// Same header format keeps cipher and key derivation of the master file
			writer.writeKdbxDatabase(master, master.getHeaderFormat(), PASSWORD);
		}
		final KdbxDatabase reread = read(output.toByteArray());

		assertEquals(entryCount + 1, reread.getAllEntries().size());
		assertEquals("new", entry(reread, "Added on phone").getPassword());
	}
}
