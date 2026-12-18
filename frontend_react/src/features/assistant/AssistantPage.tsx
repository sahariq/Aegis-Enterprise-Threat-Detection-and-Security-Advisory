import { Conversation } from "./Conversation";
import { useAssistant } from "./useAssistant";
import "./assistant.css";

export default function AssistantPage() {
  const assistant = useAssistant();
  const { sessions, activeId, newChat, switchChat, deleteChat } = assistant;

  return (
    <div className="page asst-page">
      <Conversation assistant={assistant} composerId="asst-page-composer" />
      <nav className="asst-chats panel" aria-label="Saved chats">
        <p><button type="button" className="link-button" onClick={newChat}>New chat</button></p>
        <ul>
          {sessions.map((chat) => (
            <li key={chat.id}>
              <button
                type="button"
                className={`asst-chat-name${chat.id === activeId ? " is-current" : ""}`}
                aria-current={chat.id === activeId ? "true" : undefined}
                onClick={() => switchChat(chat.id)}
              >
                {chat.messages.length ? chat.title : "Empty chat"}
              </button>
              <button type="button" className="link-button soft" aria-label={`Delete chat ${chat.title}`} onClick={() => deleteChat(chat.id)}>Delete</button>
            </li>
          ))}
        </ul>
      </nav>
    </div>
  );
}
