import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";

@Entity({ name: "users", schema: "auth" })
export class User {
  @PrimaryGeneratedColumn()
  id: number;
}
