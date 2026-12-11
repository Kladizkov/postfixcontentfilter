import asyncio
import logging
import smtplib
import unittest
from email.header import Header
from email.message import EmailMessage, Message
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pfcf


class DeliveryTests(unittest.TestCase):
    def smtp(self, replies):
        smtp = pfcf.AllRecipientsSMTP()
        smtp.ehlo_or_helo_if_needed = Mock()
        smtp.does_esmtp = False
        smtp.mail = Mock(return_value=(250, b'OK'))
        smtp.rcpt = Mock(side_effect=replies)
        smtp.data = Mock(return_value=(250, b'Queued'))
        smtp.rset = Mock()
        return smtp

    def test_partial_refusal_cancels_before_data(self):
        smtp = self.smtp([(250, b'OK'), (550, b'Refused')])
        with self.assertRaises(smtplib.SMTPRecipientsRefused):
            smtp.sendmail('sender@example.org', ['a@example.org', 'b@example.org'], b'body')
        smtp.data.assert_not_called()
        smtp.rset.assert_called_once()

    def test_all_refused_cancels_before_data(self):
        smtp = self.smtp([(450, b'Try later')])
        with self.assertRaises(smtplib.SMTPRecipientsRefused):
            smtp.sendmail('sender@example.org', ['a@example.org'], b'body')
        smtp.data.assert_not_called()

    def test_success_sends_data_once(self):
        smtp = self.smtp([(250, b'OK'), (251, b'Forwarded')])
        self.assertEqual(smtp.sendmail('sender@example.org', ['a@example.org', 'b@example.org'], b'body'), {})
        smtp.data.assert_called_once_with(b'body')

    def test_sender_refusal_does_not_send_data(self):
        smtp = self.smtp([])
        smtp.mail.return_value = (550, b'Sender refused')
        with self.assertRaises(smtplib.SMTPSenderRefused):
            smtp.sendmail('sender@example.org', ['a@example.org'], b'body')
        smtp.rcpt.assert_not_called()
        smtp.data.assert_not_called()

    def test_data_failure_raises(self):
        smtp = self.smtp([(250, b'OK')])
        smtp.data.return_value = (451, b'Try later')
        with self.assertRaises(smtplib.SMTPDataError):
            smtp.sendmail('sender@example.org', ['a@example.org'], b'body')

    def test_serialization_keeps_bcc_private(self):
        smtp = self.smtp([(250, b'OK')])
        smtp.has_extn = Mock(return_value=False)
        msg = EmailMessage()
        msg['Bcc'] = 'private@example.org'
        msg.set_content('Hello')
        smtp.send_message(msg, from_addr='sender@example.org', to_addrs=['a@example.org'])
        self.assertNotIn(b'Bcc:', smtp.data.call_args.args[0])
        self.assertIn('Bcc', msg)

    def handle_data(self, failure=None, from_header=None):
        handler = object.__new__(pfcf.CustomSMTPHandler)
        pfcf.AsyncMessage.__init__(handler)
        handler.warnOnUnknownDomain = False
        handler.domainsToCheckSpoofing = []
        handler.primarySenderDomainToFilter = 'internal.example'
        msg = EmailMessage()
        msg['From'] = 'sender@external.example'
        msg.set_content('Hello')
        envelope = SimpleNamespace(content=msg.as_bytes(), mail_from='sender@external.example',
                                   rcpt_tos=['recipient@internal.example'])
        session = SimpleNamespace(peer=('127.0.0.1', 12345))
        with patch('pfcf.AllRecipientsSMTP') as smtp, patch('pfcf.logging.info') as info, patch('pfcf.logging.exception'):
            smtp.side_effect = failure if type(failure) is OSError else None
            smtp.return_value.__enter__.return_value.send_message.side_effect = failure
            if from_header is not None:
                prepared = Message()
                prepared['From'] = from_header
                prepared['X-MailFrom'] = envelope.mail_from
                prepared['X-RcptTo'] = envelope.rcpt_tos[0]
                prepared.set_payload('Hello')
                handler.prepare_message = Mock(return_value=prepared)
            response = asyncio.run(handler.handle_DATA(None, session, envelope))
            success_logged = any(c.args == ('Send successful',) for c in info.call_args_list)
        return response, success_logged

    def test_header_object_from_is_accepted(self):
        response, logged = self.handle_data(from_header=Header('Sender <sender@external.example>'))
        self.assertTrue(response.startswith('250'))
        self.assertTrue(logged)

    def test_handler_success_returns_250(self):
        response, logged = self.handle_data()
        self.assertTrue(response.startswith('250'))
        self.assertTrue(logged)

    def test_handler_failure_returns_451_without_success_log(self):
        for failure in (OSError('Connection refused'),
                        smtplib.SMTPRecipientsRefused({'a@example.org': (550, b'Refused')}),
                        smtplib.SMTPDataError(451, b'Try later')):
            with self.subTest(failure=type(failure).__name__):
                response, logged = self.handle_data(failure)
                self.assertTrue(response.startswith('451'))
                self.assertFalse(logged)


if __name__ == '__main__':
    logging.disable(logging.CRITICAL)
    unittest.main()
