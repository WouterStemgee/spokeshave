import { Entity, ManyToOne } from "typeorm";
import { User } from "./User";

@Entity({ schema: "auth" })
export class PhotoAlbum {
  @ManyToOne(() => User)
  owner: User;
}
